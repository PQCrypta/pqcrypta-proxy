# Copyright 2021 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Module for dealing with the GitHub API. This is different from
github_actions_toolkit which only deals with the actions API. We need to use
both.

Modified by PQCrypta from google/oss-fuzz infra/cifuzz/filestore/
github_actions/github_api.py (blob 35e92eafb2cf64159c372721598e2a084a573ad4),
and copied over that file in the ClusterFuzzLite images
(.github/actions/clusterfuzzlite/*.Dockerfile):

- A listing follows the API's own pagination (the Link header's "next") and
  ends at the last page. Upstream counts the items it has seen against the
  first page's total_count and asks for the next page until the two meet; an
  artifact that expires or is deleted while the listing runs leaves it short
  for good, and it then asks for empty pages until the repository's API quota
  is spent, which fails every other workflow of the repository for the rest
  of the hour.
- find_artifact asks the API for the artifacts of that one name (the list
  endpoint's name parameter) rather than paging through every artifact of the
  repository, and returns the newest one that has not expired.
"""
import logging
import os
import sys

import requests

import filestore

# pylint: disable=wrong-import-position,import-error

sys.path.append(
    os.path.join(__file__, os.path.pardir, os.path.pardir, os.path.pardir,
                 os.path.pardir))
import retry

_MAX_ITEMS_PER_PAGE = 100

_GET_ATTEMPTS = 3
_GET_BACKOFF = 1


def get_http_auth_headers(config):
  """Returns HTTP headers for authentication to the API."""
  authorization = f'token {config.token}'
  return {
      'Authorization': authorization,
      'Accept': 'application/vnd.github.v3+json'
  }


def _get_artifacts_list_api_url(repo_owner, repo_name):
  """Returns the artifacts_api_url for |repo_name| owned by |repo_owner|."""
  github_api_url = os.getenv('GITHUB_API_URL', 'https://api.github.com')
  return (f'{github_api_url}/repos/{repo_owner}/'
          f'{repo_name}/actions/artifacts')


@retry.wrap(_GET_ATTEMPTS, _GET_BACKOFF)
def _do_get_request(*args, **kwargs):
  """Wrapped version of requests.get that does retries."""
  return requests.get(*args, **kwargs)


def _get_items(url, headers, params=None):
  """Generator that gets and yields items from a GitHub API endpoint (specified
  by |URL|, with the query |params|) sending |headers| with the get request.

  The pages are followed by the response's Link header, and the listing ends
  at the page that has no "next" link, at an empty page, or at the number of
  pages the first page's total_count accounts for, whichever comes first: an
  item that is removed while the listing runs cannot keep it asking."""
  next_url = url
  next_params = dict(params or {}, per_page=_MAX_ITEMS_PER_PAGE, page='1')
  max_pages = None
  pages = 0
  while next_url:
    response = _do_get_request(next_url, params=next_params, headers=headers)
    response_json = response.json()
    if not response.status_code == 200:
      # Check that request was successful.
      logging.error('Request to %s failed. Code: %d. Response: %s',
                    response.request.url, response.status_code, response_json)
      raise filestore.FilestoreError('Github API request failed.')
    pages += 1

    if max_pages is None:
      total_count = int(response_json.get('total_count', 0))
      max_pages = max(1, -(-total_count // _MAX_ITEMS_PER_PAGE))

    # Get the key for the items we are after.
    keys = [key for key in response_json.keys() if key != 'total_count']
    assert len(keys) == 1, keys
    items = response_json[keys[0]]

    yield from items

    if not items or pages >= max_pages:
      return
    # The next link carries the query, the page number included.
    next_url = response.links.get('next', {}).get('url')
    next_params = None


def find_artifact(artifact_name, artifacts):
  """Find the newest artifact with the name |artifact_name| that has not
  expired in |artifacts|. A listing from list_artifacts is asked for that name
  alone."""
  if isinstance(artifacts, ArtifactListing):
    artifacts = artifacts.named(artifact_name)
  newest = None
  for artifact in artifacts:
    if artifact['name'] != artifact_name or artifact['expired']:
      continue
    if newest is None or artifact['created_at'] > newest['created_at']:
      newest = artifact
  return newest


class ArtifactListing:
  """The artifacts of a repository, listed when iterated: every one of them,
  or with named(), those of one name."""

  def __init__(self, owner, repo, headers):
    self._url = _get_artifacts_list_api_url(owner, repo)
    self._headers = headers

  def __iter__(self):
    logging.debug('Getting artifacts from: %s', self._url)
    return _get_items(self._url, self._headers)

  def named(self, artifact_name):
    """Returns a generator of the artifacts named |artifact_name|."""
    logging.debug('Getting artifacts named %s from: %s', artifact_name,
                  self._url)
    return _get_items(self._url, self._headers, {'name': artifact_name})


def list_artifacts(owner, repo, headers):
  """Returns the artifacts for |owner|/|repo|, listed when iterated."""
  return ArtifactListing(owner, repo, headers)
