/*
The API gateway's own work, in nginx's JavaScript. A call goes on when its operation is in the approved contract, its token is good for this API, the caller has
the key that the token is bound to, the client has calls left, and the body has the fields of the contract. The service behind gets a statement signed here
for this one call: a transaction token, after the IETF's draft.
*/
import fs from 'fs';

const KEPT = '/kept', HOME = 'https://api.osa.test:8443', ISSUER = 'https://login.osa.test:8443/realms/lab';
const CONTRACT = JSON.parse(fs.readFileSync(`${KEPT}/openapi.json`)), API = CONTRACT['x-api'], BASE = CONTRACT.servers[0].url.slice(HOME.length);
const CURVE = {name: 'ECDSA', namedCurve: 'P-384'}, SEAL = {name: 'ECDSA', hash: 'SHA-384'};
const now = () => Math.floor(Date.now() / 1000), plain = (data) => Buffer.from(data).toString('base64url'), read = (part) => JSON.parse(Buffer.from(part, 'base64url')), bytes = (text) => new TextEncoder().encode(text);
const own = (object, name) => Object.prototype.hasOwnProperty.call(object, name) ? object[name] : undefined;   // `object[name]` alone also finds what every object inherits, such as __proto__

// Each path of the contract as a pattern, once
const PATHS = Object.keys(CONTRACT.paths).map((path) => ({path, says: CONTRACT.paths[path], names: (path.match(/{\w+}/g) || []).map((n) => n.slice(1, -1)), like: new RegExp(`^${path.replace(/{\w+}/g, '([^/]+)')}$`)}));

function No(status, why, title) {   // `why` is for the record. The caller gets the title alone
    this.status = status; this.why = why; this.title = title || {400: 'The request differs from the contract', 401: 'Send a token for this API, with its proof', 403: 'This client may not do that', 404: 'There is no such operation', 405: 'There is no such operation', 413: 'The request is too large', 429: 'Too many calls'}[status];
}

function operation(r) {
    if (r.uri.indexOf(BASE + '/') !== 0) throw new No(404, 'no version of the API at this path');
    const rest = r.uri.slice(BASE.length);
    for (const one of PATHS) {
        const found = one.like.exec(rest);
        if (!found) continue;
        const op = own(one.says, r.method.toLowerCase());
        if (!op || !op.operationId) throw new No(405, `${r.method} isn't in the contract`);
        const inPath = {};
        one.names.forEach((name, n) => { inPath[name] = found[n + 1]; });
        return {op, inPath, given: (one.says.parameters || []).concat(op.parameters || [])};
    }
    throw new No(404, 'the contract has no such path');
}

function fits(schema, value, at) {   // the part of JSON Schema that the contracts use. A word that isn't known here stops the call
    if (schema.$ref) schema = schema.$ref.slice(2).split('/').reduce((o, k) => o[k], CONTRACT);
    const kind = Array.isArray(value) ? 'array' : value === null ? 'null' : typeof value === 'number' && Number.isInteger(value) ? 'integer' : typeof value;
    for (const word of Object.keys(schema)) {
        const want = schema[word];
        if (word === 'type') { if (kind !== want && !(want === 'number' && kind === 'integer')) return `${at} isn't of type ${want}`; }
        else if (word === 'required') { const gone = want.filter((k) => own(value, k) === undefined); if (gone.length) return `${at} has no ${gone[0]}`; }
        else if (word === 'properties') { for (const k of Object.keys(value)) if (own(want, k)) { const no = fits(want[k], value[k], `${at}.${k}`); if (no) return no; } }
        else if (word === 'additionalProperties') { if (want === false) { const more = Object.keys(value).filter((k) => !own(schema.properties, k)); if (more.length) return `${at} has a field that the contract doesn't: ${more[0].slice(0, 30)}`; } }
        else if (word === 'items') { for (const item of value) { const no = fits(want, item, `${at}[]`); if (no) return no; } }
        else if (word === 'pattern') { if (!new RegExp(want).test(value)) return `${at} has another form`; }
        else if (word === 'maxLength') { if (value.length > want) return `${at} is too long`; }
        else if (word === 'minimum') { if (value < want) return `${at} is too small`; }
        else if (word === 'maximum') { if (value > want) return `${at} is too large`; }
        else if (word !== 'description') return `${at} has a rule that this gateway doesn't know: ${word}`;
    }
    return '';
}

async function signed(jwk, text, seal) {
    const key = await crypto.subtle.importKey('jwk', {kty: 'EC', crv: 'P-384', x: jwk.x, y: jwk.y}, CURVE, false, ['verify']);
    return crypto.subtle.verify(SEAL, key, Buffer.from(seal, 'base64url'), bytes(text));
}

async function keys(r, fresh) {   // the sign-in service's public keys, asked for again every twenty seconds
    const kept = ngx.shared.kept.get('keys');
    if (kept && !fresh) return JSON.parse(kept);
    const got = await r.subrequest('/_keys');
    if (got.status !== 200) throw new No(503, "the sign-in service's keys can't be read", 'Try again in a moment');
    const list = JSON.parse(got.responseText).keys.filter((k) => k.crv === 'P-384' && k.use === 'sig');
    ngx.shared.kept.set('keys', JSON.stringify(list), 20000);
    return list;
}

async function token(r) {
    const said = (r.headersIn.Authorization || '').split(' ');
    if (said.length !== 2 || said[0] !== 'DPoP') throw new No(401, 'no token that is bound to a key');
    const parts = said[1].split('.');
    let head, claims;
    try { head = read(parts[0]); claims = read(parts[1]); } catch (e) { throw new No(401, "that isn't a token"); }
    if (parts.length !== 3 || head.alg !== 'ES384' || (head.typ !== 'JWT' && head.typ !== 'at+jwt')) throw new No(401, "that isn't a token signed with ES384");
    let key = (await keys(r)).find((k) => k.kid === head.kid);
    if (!key && ngx.shared.kept.add('asked again', '1', 2000)) key = (await keys(r, true)).find((k) => k.kid === head.kid);   // a new key, or a made-up name: ask once in two seconds
    if (!key || !(await signed(key, `${parts[0]}.${parts[1]}`, parts[2]))) throw new No(401, "the sign-in service didn't sign this token");
    r.variables.client = claims.azp || ''; r.variables.who = claims.preferred_username || claims.sub || '';
    if (claims.iss !== ISSUER) throw new No(401, 'another issuer');
    if ([].concat(claims.aud || []).indexOf(API.audience) < 0) throw new No(401, `the token is for ${claims.aud}`);
    if (!(claims.exp > now()) || !(claims.iat <= now() + 5) || (claims.nbf && claims.nbf > now() + 5)) throw new No(401, "the token isn't good at this time");
    if (claims.typ !== 'Bearer' && claims.typ !== 'DPoP') throw new No(401, "that isn't an access token");
    if (!claims.cnf || !claims.cnf.jkt) throw new No(401, 'the token is bound to no key');
    return {claims, raw: said[1]};
}

async function proof(r, held) {
    const parts = (r.headersIn.DPoP || '').split('.');
    let head, claims;
    try { head = read(parts[0]); claims = read(parts[1]); } catch (e) { throw new No(401, 'no proof of the key'); }
    const key = head.jwk || {};
    if (parts.length !== 3 || head.typ !== 'dpop+jwt' || head.alg !== 'ES384' || key.crv !== 'P-384' || key.d || !(await signed(key, `${parts[0]}.${parts[1]}`, parts[2]))) throw new No(401, "the proof isn't signed with its key");
    const print = plain(await crypto.subtle.digest('SHA-256', bytes(JSON.stringify({crv: key.crv, kty: key.kty, x: key.x, y: key.y}))));
    if (print !== held.claims.cnf.jkt) throw new No(401, 'the token is bound to another key');
    if (claims.htm !== r.method || claims.htu !== HOME + r.variables.request_uri.split('?')[0] || claims.ath !== plain(await crypto.subtle.digest('SHA-256', bytes(held.raw)))) throw new No(401, 'the proof was made for another call');
    if (!(Math.abs(now() - claims.iat) <= 30)) throw new No(401, 'the proof is too old');
    if (typeof claims.jti !== 'string' || !ngx.shared.proofs.add(plain(await crypto.subtle.digest('SHA-256', bytes(claims.jti))), '1')) throw new No(401, 'the proof was used before');
}

function denied(claims) {   // what security operations took back. The keeper beside this gateway writes the file every few seconds
    const list = JSON.parse(fs.readFileSync(`${KEPT}/denied.json`));
    if (now() - list.at > 120) throw new No(503, 'the list of what was taken back is too old', 'Try again in a moment');
    const before = Math.max(own(list.clients, claims.azp) || 0, own(list.people, claims.preferred_username) || 0);
    if (claims.iat <= before) throw new No(401, 'the token was taken back');
}

function quota(r, claims) {
    const calls = ngx.shared.calls.incr(`${claims.azp} ${Math.floor(now() / 60)}`, 1, 0);
    r.headersOut['RateLimit-Policy'] = `"client";q=${API.quota};w=60`;
    r.headersOut.RateLimit = `"client";r=${Math.max(0, API.quota - calls)};t=${60 - now() % 60}`;
    if (calls > API.quota) { r.headersOut['Retry-After'] = String(60 - now() % 60); throw new No(429, `more than ${API.quota} calls in this minute`); }
}

function asked(r, found) {
    const given = {};
    found.given.forEach((p) => {
        const text = own(p.in === 'path' ? found.inPath : r.args, p.name);
        if (text === undefined) { if (p.required) throw new No(400, `no ${p.name}`); return; }
        const value = p.schema.type === 'integer' && /^\d{1,9}$/.test(text) ? Number(text) : text, no = fits(p.schema, value, p.name);
        if (no) throw new No(400, no);
        given[p.name] = value;
    });
    const more = Object.keys(r.args).filter((k) => !found.given.some((p) => p.in === 'query' && p.name === k));
    if (more.length) throw new No(400, `a question that the contract doesn't have: ${more[0].slice(0, 30)}`);
    const want = found.op.requestBody, text = r.requestText || '';
    if (!want) { if (text) throw new No(400, 'a body where the contract has none'); return {given, body: ''}; }
    if ((r.headersIn['Content-Type'] || '').split(';')[0] !== 'application/json') throw new No(400, "the body isn't JSON");
    let body;
    try { body = JSON.parse(text); } catch (e) { throw new No(400, "the body isn't JSON"); }
    const no = fits(want.content['application/json'].schema, body, 'body');
    if (no) throw new No(400, no);
    return {given, body: JSON.stringify(body)};
}

async function statement(r, found, claims, given, id) {   // for one call, one service and thirty seconds
    const key = await crypto.subtle.importKey('pkcs8', Buffer.from(fs.readFileSync('/keys/statement.p8.pem', 'utf8').replace(/-----[A-Z ]+-----|\s/g, ''), 'base64'), CURVE, false, ['sign']);
    const person = (claims.preferred_username || 'service-account-').indexOf('service-account-') !== 0;   // the sign-in service names a program's own account so
    const said = {iat: now(), exp: now() + 30, aud: 'osa.test', txn: id, sub: person ? claims.preferred_username : claims.azp, scope: found.op.operationId, req_wl: 'spiffe://osa.test/api',
                  tctx: {service: API.audience, given, client: claims.azp, person, roles: claims.roles || []}, rctx: {req_ip: r.remoteAddress}};
    const text = `${plain(JSON.stringify({typ: 'txntoken+jwt', alg: 'ES384', kid: '1'}))}.${plain(JSON.stringify(said))}`;
    return `${text}.${plain(await crypto.subtle.sign(SEAL, key, bytes(text)))}`;
}

function refuse(r, no, id) {
    r.variables.why = no.why; r.headersOut['Content-Type'] = 'application/problem+json'; r.headersOut['Cache-Control'] = 'no-store';
    if (no.status === 401) r.headersOut['WWW-Authenticate'] = 'DPoP algs="ES384"';
    r.return(no.status, JSON.stringify({type: 'about:blank', title: no.title, status: no.status, instance: `urn:uuid:${id}`}));
}

async function call(r) {
    const id = r.variables.request_id.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');
    r.variables.txn = id;
    try {
        const found = operation(r);
        r.variables.operation = found.op.operationId;
        const held = await token(r);
        await proof(r, held);
        denied(held.claims);
        quota(r, held.claims);
        const scopes = (held.claims.scope || '').split(' '), need = found.op.security[0].token;
        if (!need.every((s) => scopes.indexOf(s) >= 0)) throw new No(403, `the token has no ${need.join(' ')}`);
        const what = asked(r, found);
        r.variables.record = String(what.given.order || '');
        r.variables.statement = await statement(r, found, held.claims, what.given, id);
        const got = await r.subrequest(`/_service/${found.op.operationId}`, {method: 'POST', body: what.body || '{}'});
        if (got.status !== 200) {
            const known = {400: 'The service refused the values', 403: 'This client may not do that', 404: 'There is no such record', 429: 'The daily limit is reached', 502: 'A supplier gave no usable answer'}[got.status];
            let why = null;
            try { why = JSON.parse(got.responseText).why; } catch (e) { r.error('the service gave no reason'); }
            throw new No(why && known ? got.status : 503, why || `the service answered ${got.status}`, why && known || 'Try again in a moment');
        }
        const reply = JSON.parse(got.responseText), schema = found.op.responses['200'].content['application/json'].schema, wrong = extra(schema, reply, 'reply');
        if (wrong) throw new No(500, wrong, 'The service gave a reply that differs from the contract');
        r.headersOut['Content-Type'] = 'application/json'; r.headersOut['Cache-Control'] = 'no-store'; r.headersOut['Txn-Id'] = id;
        if (API.ends) { r.headersOut.Deprecation = `@${API.ends.said}`; r.headersOut.Sunset = API.ends.on; }
        r.return(200, JSON.stringify(reply));
    } catch (e) {
        if (!(e instanceof No)) { r.error(`${e.name || 'error'} ${String(e.stack).split('\n')[0].trim()}`); e = new No(500, `${e.name || 'error'} in the gateway`, 'Something went wrong here'); }
        refuse(r, e, id);
    }
}

function extra(schema, value, at) {   // a field that the contract doesn't have never leaves
    if (schema.$ref) schema = schema.$ref.slice(2).split('/').reduce((o, k) => o[k], CONTRACT);
    if (schema.type === 'array') { for (const item of value) { const no = extra(schema.items, item, `${at}[]`); if (no) return no; } return ''; }
    if (schema.type !== 'object') return fits(schema, value, at);
    for (const k of Object.keys(value)) { const no = own(schema.properties, k) ? extra(schema.properties[k], value[k], `${at}.${k}`) : `${at} has a field that the contract doesn't: ${k}`; if (no) return no; }
    return '';
}

export default {call};
