// Cloudflare's Email Address Obfuscation replaces every address in our HTML
// with "[email protected]" and puts it back by script. For our contact
// addresses that is what we want. For the made-up addresses in examples it
// breaks React hydration and shows readers the placeholder.
//
// Cloudflare leaves the text between these two comments alone. A comment next
// to the address would split a text node and break hydration too, so they go
// around the whole body: React skips comments there.
const OFF = '<!--email_off-->';
const ON = '<!--/email_off-->';

// Only these count as made up. Any other address keeps the page as it is, so
// a new contact address stays hidden without anyone editing this list.
const EXAMPLE_DOMAIN = /(^|\.)(acme\.com|example\.(com|net|org)|example)$/;
const EXAMPLE_ADDRESSES = ['git@github.com'];

function isExample(address) {
    const lower = address.toLowerCase();
    return EXAMPLE_ADDRESSES.includes(lower) || EXAMPLE_DOMAIN.test(lower.split('@')[1]);
}

// The addresses Cloudflare would rewrite: it does not look inside scripts,
// styles or comments.
function addresses(html) {
    const visible = html
        .replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1\s*>|<!--[\s\S]*?-->/gi, ' ')
        .replace(/&#0*64;|&#x0*40;|&commat;|%40/gi, '@');
    return visible.match(/[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}/gi) ?? [];
}

// Returns the page with its body wrapped, or unchanged when it has no example
// address, has any other address, or is already wrapped.
export function emailOff(html) {
    const found = addresses(html);
    if (found.length === 0 || !found.every(isExample) || html.includes(OFF)) return html;
    const open = html.match(/<body\b[^>]*>/i);
    const end = html.lastIndexOf('</body>');
    if (!open || end === -1) return html;
    const start = open.index + open[0].length;
    return html.slice(0, start) + OFF + html.slice(start, end) + ON + html.slice(end);
}
