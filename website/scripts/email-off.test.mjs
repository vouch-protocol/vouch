import assert from 'node:assert/strict';
import { test } from 'node:test';
import { emailOff } from './email-off.mjs';

const page = (body) => `<html><head></head><body class="a">${body}</body></html>`;

test('wraps the body of a page with only example addresses', () => {
    for (const address of ['asha@acme.com', 'ana@example.com', 'bob@acme.example', 'git@github.com']) {
        const out = emailOff(page(`<p>${address}</p>`));
        assert.equal(out, page(`<!--email_off--><p>${address}</p><!--/email_off-->`));
        assert.equal(emailOff(out), out);
    }
});

test('leaves a page with a contact address alone', () => {
    for (const address of [
        'ram@vouch-protocol.org',
        'ask@vouch-protocol.org',
        'vouch.protocol.official@gmail.com',
        'conformance@c2pa.org',
        'public-credentials@w3.org',
        'someone@github.com',
        'ram@notacme.com',
        'ram@acme.com.evil.net',
    ]) {
        for (const body of [
            `<p>${address}</p>`,
            `<p>asha@acme.com</p><a href="mailto:${address}">write</a>`,
            `<p>asha@acme.com ${address.replace('@', '&#64;')}</p>`,
        ]) {
            assert.equal(emailOff(page(body)), page(body), body);
        }
    }
});

test('ignores scripts and pages with no address', () => {
    const none = page('<p>hello</p><script>"asha@acme.com"</script>');
    assert.equal(emailOff(none), none);
    const mixed = page('<p>asha@acme.com</p><script>"ram@vouch-protocol.org"</script>');
    assert.notEqual(emailOff(mixed), mixed);
});
