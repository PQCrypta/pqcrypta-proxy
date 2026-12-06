// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// The interstitial's script: hands the challenge to a worker and, with the
// number it finds, asks the proxy for a pass (see src/challenge.rs).
'use strict';

const PREFIX = '/.well-known/pqcrypta-challenge/';

// English, for a message the page does not carry in its own language
const ENGLISH = {
    progress: 'Working… {percent}%',
    done: 'Done in {seconds} s. Continuing…',
    couldNotStart: 'The check could not start. Reload the page to try again.',
    didNotFinish: 'The check did not finish. Reload the page to try again.',
    couldNotRun: 'The check could not run in this browser. Reload the page to try again.',
};

// The messages in the page's language (src/challenge.rs, data-messages)
function messagesOf(root) {
    try {
        return { ...ENGLISH, ...JSON.parse(root.dataset.messages || '{}') };
    } catch {
        return ENGLISH;
    }
}

function base64url(text) {
    const bytes = new TextEncoder().encode(text);
    let binary = '';
    for (const b of bytes) binary += String.fromCharCode(b);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function start() {
    const root = document.getElementById('pqc-challenge');
    const status = document.getElementById('pqc-status');
    if (!root || !status) return;
    const text = messagesOf(root);
    // Numbers as the page's language writes them
    const lang = document.documentElement.lang || 'en';
    const tenths = new Intl.NumberFormat(lang, { minimumFractionDigits: 1, maximumFractionDigits: 1 });
    const whole = new Intl.NumberFormat(lang, { maximumFractionDigits: 0 });
    let challenge;
    try {
        challenge = JSON.parse(root.dataset.challenge);
    } catch {
        status.textContent = text.couldNotStart;
        return;
    }
    // The interstitial stands at the address asked for: return there
    const back = location.pathname + location.search;
    const began = performance.now();
    const worker = new Worker(PREFIX + 'worker.js');
    worker.addEventListener('message', (event) => {
        const { number, progress } = event.data;
        if (progress !== undefined) {
            status.textContent = text.progress.replace('{percent}', whole.format(Math.min(99, Math.round(progress * 100))));
            return;
        }
        worker.terminate();
        if (number === null) {
            status.textContent = text.didNotFinish;
            return;
        }
        const seconds = tenths.format((performance.now() - began) / 1000);
        status.textContent = text.done.replace('{seconds}', seconds);
        const solution = {
            algorithm: challenge.algorithm,
            challenge: challenge.challenge,
            number,
            salt: challenge.salt,
            signature: challenge.signature,
        };
        const query = new URLSearchParams({ solution: base64url(JSON.stringify(solution)), return: back });
        location.replace(PREFIX + 'pass?' + query.toString());
    });
    worker.addEventListener('error', () => {
        status.textContent = text.couldNotRun;
    });
    worker.postMessage(challenge);
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
} else {
    start();
}
