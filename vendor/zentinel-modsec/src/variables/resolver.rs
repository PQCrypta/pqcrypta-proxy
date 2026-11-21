//! Variable resolution engine.

use super::collection::HashMapCollection;
use super::{RequestData, ResponseData, TxCollection};
use crate::parser::{Selection, VariableName, VariableSpec, XmlTarget};
use std::borrow::Cow;
use std::fmt;

/// The name of one resolved value, kept in parts until someone needs the text.
///
/// Most values a rule resolves never match, so their names are never read.
/// `Display` renders the same text the resolver used to build eagerly:
/// `REQUEST_URI` for a scalar, `ARGS:id` for a collection member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedName<'a> {
    collection: &'static str,
    member: Option<Cow<'a, str>>,
}

impl<'a> ResolvedName<'a> {
    fn scalar(name: &'static str) -> Self {
        Self {
            collection: name,
            member: None,
        }
    }

    fn member(collection: &'static str, member: impl Into<Cow<'a, str>>) -> Self {
        Self {
            collection,
            member: Some(member.into()),
        }
    }
}

impl fmt::Display for ResolvedName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.collection)?;
        if let Some(member) = &self.member {
            f.write_str(":")?;
            f.write_str(member)?;
        }
        Ok(())
    }
}

/// One resolved value: its name and its text, borrowed where the request,
/// the response or TX already hold it.
pub type ResolvedValue<'a> = (ResolvedName<'a>, Cow<'a, str>);

/// A scalar variable's single value.
fn scalar<'a>(name: &'static str, value: impl Into<Cow<'a, str>>) -> Vec<ResolvedValue<'a>> {
    vec![(ResolvedName::scalar(name), value.into())]
}

/// Variable resolver for transaction context.
pub struct VariableResolver<'a> {
    request: &'a RequestData,
    response: &'a ResponseData,
    tx: &'a TxCollection,
    matched_var: Option<&'a str>,
    matched_vars: &'a [(String, String)],
    /// Carried alongside the other resolver inputs for symmetry; no variable
    /// reads it yet (`TX:0`..`TX:9` are served from the TX collection).
    #[allow(dead_code)]
    captures: &'a [String],
}

impl<'a> VariableResolver<'a> {
    /// Create a new resolver.
    pub fn new(
        request: &'a RequestData,
        response: &'a ResponseData,
        tx: &'a TxCollection,
        matched_var: Option<&'a str>,
        matched_vars: &'a [(String, String)],
        captures: &'a [String],
    ) -> Self {
        Self {
            request,
            response,
            tx,
            matched_var,
            matched_vars,
            captures,
        }
    }

    /// Resolve a variable specification to owned name and value pairs.
    pub fn resolve(&self, spec: &VariableSpec) -> Vec<(String, String)> {
        self.resolve_borrowed(spec)
            .into_iter()
            .map(|(name, value)| (name.to_string(), value.into_owned()))
            .collect()
    }

    /// Resolve a variable specification to values without copying them.
    ///
    /// The values borrow from the request, the response and TX; the names
    /// borrow member keys from those and from `spec`. Nothing is formatted or
    /// cloned for a value until a caller asks for it, which rule evaluation
    /// does only for the values that match.
    pub fn resolve_borrowed<'s>(&self, spec: &'s VariableSpec) -> Vec<ResolvedValue<'s>>
    where
        'a: 's,
    {
        let mut values = self.resolve_variable(spec.name, &spec.selection);

        // Apply exclusions
        if !spec.exclusions.is_empty() {
            values.retain(|(name, _)| {
                !spec
                    .exclusions
                    .iter()
                    .any(|e| e.matches(name.collection, name.member.as_deref()))
            });
        }
        values
    }

    /// Resolve a variable by name.
    fn resolve_variable<'s>(
        &self,
        name: VariableName,
        selection: &'s Option<Selection>,
    ) -> Vec<ResolvedValue<'s>>
    where
        'a: 's,
    {
        let request: &'a RequestData = self.request;
        let response: &'a ResponseData = self.response;
        match name {
            // Request variables
            VariableName::RequestUri => scalar("REQUEST_URI", &request.uri),
            VariableName::RequestUriRaw => scalar("REQUEST_URI_RAW", &request.uri_raw),
            VariableName::RequestMethod => scalar("REQUEST_METHOD", &request.method),
            VariableName::RequestProtocol => scalar("REQUEST_PROTOCOL", &request.protocol),
            VariableName::QueryString => scalar("QUERY_STRING", &request.query_string),
            VariableName::RequestFilename => scalar("REQUEST_FILENAME", &request.path),
            VariableName::RequestLine => {
                // The request line as it arrived. CRS 920100 tests this with a
                // negated regex, so leaving it unresolved made that rule match
                // every request rather than none.
                let uri = if request.uri_raw.is_empty() {
                    &request.uri
                } else {
                    &request.uri_raw
                };
                scalar(
                    "REQUEST_LINE",
                    format!("{} {} {}", request.method, uri, request.protocol),
                )
            }
            VariableName::RequestBasename => {
                // Final segment of the decoded path. ModSecurity splits on both
                // separators, so a Windows-style path does not hide the
                // basename. Empty, and present, for a path ending in one: CRS's
                // 920200 tests `!@endsWith .pdf` on it for `/`.
                let basename = request.path.rsplit(['/', '\\']).next().unwrap_or("");
                scalar("REQUEST_BASENAME", basename)
            }
            VariableName::ArgsCombinedSize => {
                let size: usize = [&request.args_get, &request.args_post]
                    .iter()
                    .flat_map(|c| c.iter())
                    .map(|(name, value)| name.len() + value.len())
                    .sum();
                scalar("ARGS_COMBINED_SIZE", size.to_string())
            }
            // REQUEST_BODY: the raw body after the URLENCODED or JSON processor,
            // or when ctl:forceRequestBodyVariable=On (CRS 901340, for a body
            // no processor parses); see RequestData::request_body_variable.
            VariableName::RequestBody => {
                if request.request_body_variable() {
                    scalar("REQUEST_BODY", request.body_str())
                } else {
                    vec![]
                }
            }
            VariableName::RequestBodyLength => {
                scalar("REQUEST_BODY_LENGTH", request.body_length().to_string())
            }

            // Collections
            VariableName::Args => self.resolve_collection_from_all_args(selection),
            VariableName::ArgsGet => {
                self.resolve_collection(&request.args_get, "ARGS_GET", selection)
            }
            VariableName::ArgsPost => {
                self.resolve_collection(&request.args_post, "ARGS_POST", selection)
            }
            VariableName::ArgsNames => self.resolve_collection_names(
                &[&request.args_get, &request.args_post],
                "ARGS_NAMES",
                selection,
            ),
            VariableName::ArgsGetNames => {
                self.resolve_collection_names(&[&request.args_get], "ARGS_GET_NAMES", selection)
            }
            VariableName::ArgsPostNames => {
                self.resolve_collection_names(&[&request.args_post], "ARGS_POST_NAMES", selection)
            }
            VariableName::RequestHeaders => {
                self.resolve_collection_ci(&request.headers, "REQUEST_HEADERS", selection)
            }
            VariableName::RequestHeadersNames => self.resolve_collection_names(
                &[&request.headers],
                "REQUEST_HEADERS_NAMES",
                selection,
            ),
            VariableName::RequestCookies => {
                self.resolve_collection(&request.cookies, "REQUEST_COOKIES", selection)
            }
            VariableName::RequestCookiesNames => self.resolve_collection_names(
                &[&request.cookies],
                "REQUEST_COOKIES_NAMES",
                selection,
            ),

            // Multipart body processor results
            VariableName::MultipartPartHeaders => self.resolve_collection(
                &request.multipart_part_headers,
                "MULTIPART_PART_HEADERS",
                selection,
            ),
            VariableName::Files => self.resolve_collection(&request.files, "FILES", selection),
            VariableName::FilesNames => {
                self.resolve_collection_names(&[&request.files], "FILES_NAMES", selection)
            }
            VariableName::FilesSizes => {
                self.resolve_collection(&request.files_sizes, "FILES_SIZES", selection)
            }
            VariableName::UniqueId => {
                if request.unique_id.is_empty() {
                    vec![]
                } else {
                    scalar("UNIQUE_ID", &request.unique_id)
                }
            }
            // Always present -- "0" without uploads -- so a rule comparing the
            // total against a limit, or against 0, finds a value, as in
            // ModSecurity.
            VariableName::FilesCombinedSize => scalar(
                "FILES_COMBINED_SIZE",
                request.files_combined_size.to_string(),
            ),

            // The multipart processor's findings (variables::multipart):
            // absent when it did not run, 0 or 1 when it did
            VariableName::MultipartStrictError => {
                self.multipart_flag("MULTIPART_STRICT_ERROR", |f| f.strict_error().into())
            }
            VariableName::MultipartBoundaryQuoted => {
                self.multipart_flag("MULTIPART_BOUNDARY_QUOTED", |f| f.boundary_quoted.into())
            }
            VariableName::MultipartBoundaryWhitespace => self
                .multipart_flag("MULTIPART_BOUNDARY_WHITESPACE", |f| {
                    f.boundary_whitespace.into()
                }),
            VariableName::MultipartDataBefore => {
                self.multipart_flag("MULTIPART_DATA_BEFORE", |f| f.data_before.into())
            }
            VariableName::MultipartDataAfter => {
                self.multipart_flag("MULTIPART_DATA_AFTER", |f| f.data_after.into())
            }
            VariableName::MultipartHeaderFolding => {
                self.multipart_flag("MULTIPART_HEADER_FOLDING", |f| f.header_folding.into())
            }
            VariableName::MultipartInvalidHeaderFolding => self
                .multipart_flag("MULTIPART_INVALID_HEADER_FOLDING", |f| {
                    f.invalid_header_folding.into()
                }),
            VariableName::MultipartLfLine => {
                self.multipart_flag("MULTIPART_LF_LINE", |f| f.lf_line.into())
            }
            VariableName::MultipartCrlfLfLines => self
                .multipart_flag("MULTIPART_CRLF_LF_LINES", |f| {
                    (f.crlf_line && f.lf_line).into()
                }),
            VariableName::MultipartMissingSemicolon => self
                .multipart_flag("MULTIPART_MISSING_SEMICOLON", |f| {
                    f.missing_semicolon.into()
                }),
            VariableName::MultipartInvalidQuoting => {
                self.multipart_flag("MULTIPART_INVALID_QUOTING", |f| f.invalid_quoting.into())
            }
            VariableName::MultipartInvalidPart => {
                self.multipart_flag("MULTIPART_INVALID_PART", |f| f.invalid_part.into())
            }
            VariableName::MultipartFileLimitExceeded => self
                .multipart_flag("MULTIPART_FILE_LIMIT_EXCEEDED", |f| {
                    f.file_limit_exceeded.into()
                }),
            VariableName::MultipartUnmatchedBoundary => {
                self.multipart_flag("MULTIPART_UNMATCHED_BOUNDARY", |f| f.unmatched_boundary)
            }
            // Present, empty, when no processor applies, as in ModSecurity:
            // CRS's 901340 (`!@rx (?:URLENCODED|MULTIPART|XML|JSON)`) forces
            // REQUEST_BODY for exactly that body, and a negated operator does
            // not match an absent variable.
            VariableName::ReqBodyProcessor => scalar("REQBODY_PROCESSOR", &request.body_processor),

            // A body the processor could not handle. These resolved to nothing
            // before, so CRS rule 200002 (`SecRule REQBODY_ERROR "!@eq 0"`)
            // could never fire and a rejected body passed unexamined and
            // unreported.
            //
            // REQBODY_ERROR always has a value -- "0" when the body processed
            // cleanly -- because a rule comparing it against 0 must be able to
            // find it. REQBODY_ERROR_MSG is absent unless there is a message,
            // matching ModSecurity.
            VariableName::ReqBodyError | VariableName::ReqBodyProcessorError => {
                let flag = if request.body_error.is_some() {
                    "1"
                } else {
                    "0"
                };
                scalar("REQBODY_ERROR", flag)
            }
            VariableName::ReqBodyErrorMsg | VariableName::ReqBodyProcessorErrorMsg => {
                match &request.body_error {
                    Some(msg) => scalar("REQBODY_ERROR_MSG", msg),
                    None => vec![],
                }
            }

            // Response variables
            VariableName::ResponseStatus => scalar("RESPONSE_STATUS", response.status.to_string()),
            VariableName::ResponseBody => scalar("RESPONSE_BODY", response.body_str()),
            VariableName::ResponseContentType => {
                scalar("RESPONSE_CONTENT_TYPE", &response.content_type)
            }
            VariableName::ResponseHeaders => {
                self.resolve_collection_ci(&response.headers, "RESPONSE_HEADERS", selection)
            }

            // TX collection
            VariableName::Xml => self.resolve_xml(selection),

            VariableName::Tx => self.resolve_tx_collection(selection),

            // Client/Server info
            VariableName::RemoteAddr => scalar("REMOTE_ADDR", &request.client_ip),
            VariableName::RemotePort => scalar("REMOTE_PORT", request.client_port.to_string()),
            VariableName::ServerName => scalar("SERVER_NAME", &request.server_name),
            VariableName::ServerAddr => scalar("SERVER_ADDR", &request.server_addr),
            VariableName::ServerPort => scalar("SERVER_PORT", request.server_port.to_string()),

            // Matched variables
            VariableName::MatchedVar => {
                if let Some(v) = self.matched_var {
                    scalar("MATCHED_VAR", v)
                } else {
                    vec![]
                }
            }
            VariableName::MatchedVars => {
                let matched_vars: &'a [(String, String)] = self.matched_vars;
                matched_vars
                    .iter()
                    .map(|(k, v)| {
                        (
                            ResolvedName::member("MATCHED_VARS", k.as_str()),
                            Cow::Borrowed(v.as_str()),
                        )
                    })
                    .collect()
            }
            VariableName::MatchedVarName => match self.matched_vars.last() {
                Some((name, _)) => scalar("MATCHED_VAR_NAME", name),
                None => vec![],
            },
            VariableName::MatchedVarsNames => {
                let matched_vars: &'a [(String, String)] = self.matched_vars;
                matched_vars
                    .iter()
                    .map(|(k, _)| {
                        (
                            ResolvedName::member("MATCHED_VARS_NAMES", k.as_str()),
                            Cow::Borrowed(k.as_str()),
                        )
                    })
                    .collect()
            }

            // Default - empty
            _ => vec![],
        }
    }

    /// Resolve a collection with optional selection.
    fn resolve_collection<'s>(
        &self,
        collection: &'s HashMapCollection,
        prefix: &'static str,
        selection: &'s Option<Selection>,
    ) -> Vec<ResolvedValue<'s>> {
        let mut values = Vec::new();
        self.resolve_collection_into(&mut values, collection, prefix, selection, false);
        values
    }

    /// Resolve a collection where keys are matched case-insensitively (HTTP headers).
    fn resolve_collection_ci<'s>(
        &self,
        collection: &'s HashMapCollection,
        prefix: &'static str,
        selection: &'s Option<Selection>,
    ) -> Vec<ResolvedValue<'s>> {
        let mut values = Vec::new();
        self.resolve_collection_into(&mut values, collection, prefix, selection, true);
        values
    }

    /// Append a collection's selected values to `values`, straight from the
    /// collection: nothing is gathered in between.
    fn resolve_collection_into<'s>(
        &self,
        values: &mut Vec<ResolvedValue<'s>>,
        collection: &'s HashMapCollection,
        prefix: &'static str,
        selection: &'s Option<Selection>,
        lowercase_key: bool,
    ) {
        match selection {
            Some(Selection::Key(key)) => {
                let lookup = if lowercase_key && key.bytes().any(|b| b.is_ascii_uppercase()) {
                    Cow::Owned(key.to_ascii_lowercase())
                } else {
                    Cow::Borrowed(key.as_str())
                };
                values.extend(keyed(prefix, key, collection.values(&lookup)));
            }
            Some(Selection::Regex(pattern)) => {
                values.extend(members(prefix, collection.iter_regex(pattern)));
            }
            None => values.extend(members(prefix, collection.iter())),
        }
    }

    /// Resolve ARGS collection (GET + POST combined).
    /// Resolve an `XML:` target against the flattened XML body.
    ///
    /// The XML body processor flattens element text to `xml.<path>` and
    /// attributes to `xml.<path>.@<name>` in the XML collection (not ARGS,
    /// as in ModSecurity). `XML:/*` and `XML://@*`
    /// are exactly those two sets, so they are answered from the flattening
    /// rather than by evaluating XPath.
    ///
    /// Values are reported under their XPath-style name -- `xml.order.item.@id`
    /// is reported as `XML:/order/item/@id` -- so `%{MATCHED_VAR_NAME}` in a
    /// rule's `logdata` names the node the way the rule addressed it.
    /// One `MULTIPART_*` variable: absent when the multipart processor did
    /// not run.
    fn multipart_flag(
        &self,
        name: &'static str,
        get: impl Fn(&super::multipart::MultipartFlags) -> u8,
    ) -> Vec<ResolvedValue<'a>> {
        self.request
            .multipart
            .as_ref()
            .map(|f| scalar(name, get(f).to_string()))
            .unwrap_or_default()
    }

    fn resolve_xml(&self, selection: &Option<Selection>) -> Vec<ResolvedValue<'a>> {
        let Some(target) = XmlTarget::from_selection(selection.as_ref()) else {
            // An XPath expression this engine cannot express. Reported when the
            // rules load, so there is nothing to say per request.
            return vec![];
        };

        let request: &'a RequestData = self.request;
        request
            .xml
            .iter()
            .filter_map(|(name, value)| {
                let path = name.strip_prefix("xml.")?;
                // An XML element name cannot begin with `@`, so `.@` only ever
                // marks the attribute segment this processor appends.
                let is_attribute = path.contains(".@");
                let wanted = match target {
                    XmlTarget::Elements => !is_attribute,
                    XmlTarget::Attributes => is_attribute,
                    XmlTarget::All => true,
                };
                if !wanted {
                    return None;
                }
                Some((
                    ResolvedName::member("XML", format!("/{}", path.replace('.', "/"))),
                    Cow::Borrowed(value),
                ))
            })
            .collect()
    }

    fn resolve_collection_from_all_args<'s>(
        &self,
        selection: &'s Option<Selection>,
    ) -> Vec<ResolvedValue<'s>>
    where
        'a: 's,
    {
        let request: &'a RequestData = self.request;
        let mut result = Vec::new();
        for collection in [&request.args_get, &request.args_post] {
            self.resolve_collection_into(&mut result, collection, "ARGS", selection, false);
        }
        result
    }

    /// Resolve a `*_NAMES` collection: the values are the keys of the backing
    /// collection(s), one entry per stored value (duplicates preserved,
    /// matching ModSecurity).
    fn resolve_collection_names<'s>(
        &self,
        collections: &[&'s HashMapCollection],
        prefix: &'static str,
        selection: &Option<Selection>,
    ) -> Vec<ResolvedValue<'s>> {
        let mut result = Vec::new();
        for collection in collections {
            for (key, _) in collection.iter() {
                let selected = match selection {
                    Some(Selection::Key(sel)) => key.eq_ignore_ascii_case(sel),
                    Some(Selection::Regex(pattern)) => pattern.is_match(key),
                    None => true,
                };
                if selected {
                    result.push((ResolvedName::member(prefix, key), Cow::Borrowed(key)));
                }
            }
        }
        result
    }

    /// Resolve TX collection.
    fn resolve_tx_collection<'s>(&self, selection: &'s Option<Selection>) -> Vec<ResolvedValue<'s>>
    where
        'a: 's,
    {
        let tx: &'a TxCollection = self.tx;
        match selection {
            Some(Selection::Key(key)) => keyed("TX", key, tx.values(key)).collect(),
            Some(Selection::Regex(pattern)) => members("TX", tx.iter_regex(pattern)).collect(),
            None => members("TX", tx.iter()).collect(),
        }
    }
}

/// Name every `(key, value)` of a collection as `PREFIX:key`.
fn members<'s>(
    prefix: &'static str,
    entries: impl Iterator<Item = (&'s str, &'s str)>,
) -> impl Iterator<Item = ResolvedValue<'s>> {
    entries.map(move |(k, v)| (ResolvedName::member(prefix, k), Cow::Borrowed(v)))
}

/// Name every value a `PREFIX:key` selection found as the rule wrote the key.
fn keyed<'s>(
    prefix: &'static str,
    key: &'s str,
    values: &'s [String],
) -> impl Iterator<Item = ResolvedValue<'s>> {
    values
        .iter()
        .map(move |v| (ResolvedName::member(prefix, key), Cow::Borrowed(v.as_str())))
}

#[cfg(test)]
mod tests {
    use crate::parser::TargetExclusion;

    /// Whether `exclusion` leaves out a value named `key` in its rendered form.
    fn excluded(key: &str, exclusion: &str) -> bool {
        let e = TargetExclusion::parse(exclusion);
        match key.split_once(':') {
            Some((collection, member)) => e.matches(collection, Some(member)),
            None => e.matches(key, None),
        }
    }

    #[test]
    fn test_invalid_exclusion_regex_excludes_nothing() {
        assert!(!excluded("ARGS:x", "ARGS:/(unclosed/"));
        assert!(!excluded("ARGS:(unclosed", "ARGS:/(unclosed/"));
    }

    #[test]
    fn test_exclusion_exact_key() {
        assert!(excluded("ARGS:password", "ARGS:password"));
        assert!(excluded("ARGS:Password", "ARGS:password"));
        // Must NOT be a prefix/substring match.
        assert!(!excluded("ARGS:password2", "ARGS:password"));
        assert!(!excluded("ARGS:xpassword", "ARGS:password"));
        // Different collection.
        assert!(!excluded("REQUEST_COOKIES:password", "ARGS:password"));
        // A keyed exclusion cannot select a scalar variable.
        assert!(!excluded("ARGS", "ARGS:password"));
    }

    #[test]
    fn test_exclusion_regex_key() {
        // CRS pattern: SecRuleUpdateTargetById 941100 "!REQUEST_COOKIES:/^_ga(?:_\w+)?$/"
        assert!(excluded(
            "REQUEST_COOKIES:_ga_ABC123",
            r"REQUEST_COOKIES:/^_ga(?:_\w+)?$/"
        ));
        assert!(excluded(
            "REQUEST_COOKIES:_GA",
            r"REQUEST_COOKIES:/^_ga(?:_\w+)?$/"
        ));
        assert!(!excluded(
            "REQUEST_COOKIES:session",
            r"REQUEST_COOKIES:/^_ga(?:_\w+)?$/"
        ));
    }

    #[test]
    fn test_exclusion_whole_collection() {
        assert!(excluded("ARGS:anything", "ARGS"));
        assert!(excluded("ARGS", "ARGS"));
        assert!(!excluded("ARGS_NAMES:anything", "ARGS"));
    }
}
