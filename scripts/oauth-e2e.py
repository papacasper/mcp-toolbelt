#!/usr/bin/env python3
"""End-to-end check of the OAuth layer (src/oauth.ts + /connect).

Usage: oauth-e2e.py <server-base> <public-base> <mcptb_key>
  server-base  where the toolbelt app answers directly, e.g. http://127.0.0.1:3499 (local)
               or https://papacasper.com/mcp (production, through nginx)
  public-base  origin used for /.well-known, e.g. http://127.0.0.1:3499 or https://papacasper.com
Spends at most 2 credits (two csv_to_json calls). Prints PASS/FAIL per check; exit 1 on any FAIL.
"""
import base64, hashlib, json, re, secrets, sys, urllib.error, urllib.parse, urllib.request

BASE, PUB, KEY = sys.argv[1].rstrip('/'), sys.argv[2].rstrip('/'), sys.argv[3]
REDIRECT = 'https://claude.ai/api/mcp/auth_callback'
fails = 0

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None
opener = urllib.request.build_opener(NoRedirect)

def req(method, url, data=None, headers=None, form=False):
    h = dict(headers or {})
    h.setdefault('User-Agent', 'mcp-toolbelt-oauth-e2e/1.0')  # Cloudflare blocks Python-urllib (error 1010)
    body = None
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode(); h.setdefault('Content-Type', 'application/x-www-form-urlencoded')
        else:
            body = json.dumps(data).encode(); h.setdefault('Content-Type', 'application/json')
    r = urllib.request.Request(url, data=body, method=method, headers=h)
    try:
        resp = opener.open(r, timeout=60)
        return resp.status, dict(resp.headers), resp.read().decode(errors='replace')
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode(errors='replace')

def check(name, cond, detail=''):
    global fails
    print(('PASS ' if cond else 'FAIL ') + name + ('' if cond else f'  [{detail[:300]}]'))
    if not cond:
        fails += 1

def rpc(token, method, params=None, id=1):
    h = {'Accept': 'application/json, text/event-stream'}
    if token:
        h['Authorization'] = 'Bearer ' + token
    return req('POST', BASE + '/connect', {'jsonrpc': '2.0', 'id': id, 'method': method, 'params': params or {}}, h)

# 1. unauthenticated /connect -> 401 with resource_metadata
s, h, b = rpc(None, 'initialize')
wa = {k.lower(): v for k, v in h.items()}.get('www-authenticate', '')
check('401 without token', s == 401, f'{s} {b}')
m = re.search(r'resource_metadata="([^"]+)"', wa)
check('WWW-Authenticate has resource_metadata', bool(m), wa)
prm_path = urllib.parse.urlparse(m.group(1)).path if m else '/.well-known/oauth-protected-resource/mcp/connect'

# 2. discovery
s, _, b = req('GET', PUB + prm_path); prm = json.loads(b) if s == 200 else {}
check('protected resource metadata', s == 200 and prm.get('authorization_servers'), b)
issuer = prm.get('authorization_servers', ['x'])[0]
ipath = urllib.parse.urlparse(issuer).path
s, _, b = req('GET', PUB + '/.well-known/oauth-authorization-server' + ipath); asm = json.loads(b) if s == 200 else {}
check('authorization server metadata', s == 200 and asm.get('issuer') == issuer, b)
check('S256 advertised', 'S256' in asm.get('code_challenge_methods_supported', []), b)

def local(url):  # endpoints are published with the public prefix; map to BASE for local runs
    p = urllib.parse.urlparse(url).path
    return BASE + re.sub(r'^/mcp', '', p) if BASE.startswith('http://127.') else url

# 3. dynamic client registration
s, _, b = req('POST', local(asm['registration_endpoint']), {'client_name': 'e2e test', 'redirect_uris': [REDIRECT], 'token_endpoint_auth_method': 'none'})
cl = json.loads(b) if s == 201 else {}
check('register client', s == 201 and cl.get('client_id'), b)
s, _, b = req('POST', local(asm['registration_endpoint']), {'redirect_uris': ['http://evil.example/cb']})
check('reject non-https redirect', s == 400, b)

# 4. authorize with PKCE
verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
state = secrets.token_hex(8)
q = dict(response_type='code', client_id=cl.get('client_id', ''), redirect_uri=REDIRECT, code_challenge=challenge,
         code_challenge_method='S256', state=state, scope='tools', resource=prm.get('resource', ''))
s, h, b = req('GET', local(asm['authorization_endpoint']) + '?' + urllib.parse.urlencode(q))
rid = re.search(r'name="request_id" value="([^"]+)"', b)
check('consent page', s == 200 and rid, b)
hl = {k.lower(): v for k, v in h.items()}
check('consent page not frameable', 'deny' in hl.get('x-frame-options', '').lower(), str(hl))
s, h, b = req('GET', local(asm['authorization_endpoint']) + '?' + urllib.parse.urlencode({**q, 'code_challenge_method': 'plain'}))
check('plain PKCE rejected (redirect with error)', s == 302 and 'error=invalid_request' in h.get('Location', h.get('location', '')), f'{s} {h}')

s, h, b = req('POST', local(asm['authorization_endpoint']), {'request_id': rid.group(1) if rid else '', 'api_key': 'mcptb_wrong'}, form=True)
check('wrong key rejected on page', s == 400 and 'recognised' in b, f'{s} {b[:200]}')
s, h, b = req('POST', local(asm['authorization_endpoint']), {'request_id': rid.group(1) if rid else '', 'api_key': KEY}, form=True)
loc = {k.lower(): v for k, v in h.items()}.get('location', '')
lq = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
check('redirect back with code and state', s == 303 and loc.startswith(REDIRECT) and lq.get('state') == [state] and lq.get('code'), f'{s} {loc}')
code = (lq.get('code') or [''])[0]

# 5. token exchange
tok_url = local(asm['token_endpoint'])
s, _, b = req('POST', tok_url, dict(grant_type='authorization_code', code=code, redirect_uri=REDIRECT, client_id=cl.get('client_id'), code_verifier='x' * 43), form=True)
check('wrong PKCE verifier rejected', s == 400 and 'invalid_grant' in b, b)
# that attempt consumed the code (single use) -> run authorize again for a fresh one
s, h, b = req('GET', local(asm['authorization_endpoint']) + '?' + urllib.parse.urlencode(q))
rid = re.search(r'name="request_id" value="([^"]+)"', b)
s, h, b = req('POST', local(asm['authorization_endpoint']), {'request_id': rid.group(1), 'api_key': KEY}, form=True)
code = urllib.parse.parse_qs(urllib.parse.urlparse({k.lower(): v for k, v in h.items()}['location']).query)['code'][0]
s, _, b = req('POST', tok_url, dict(grant_type='authorization_code', code=code, redirect_uri=REDIRECT, client_id=cl.get('client_id'), code_verifier=verifier, resource=prm.get('resource', '')), form=True)
tk = json.loads(b) if s == 200 else {}
check('token exchange', s == 200 and tk.get('access_token', '').startswith('mcpat_') and tk.get('refresh_token'), b)
s, _, b = req('POST', tok_url, dict(grant_type='authorization_code', code=code, redirect_uri=REDIRECT, client_id=cl.get('client_id'), code_verifier=verifier), form=True)
check('code is single use', s == 400, b)

# 6. MCP over /connect with the token
at = tk.get('access_token', '')
s, _, b = rpc(at, 'initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'e2e', 'version': '1'}})
check('initialize with token', s == 200 and '"2025-06-18"' in b, b)
s, _, b = rpc(at, 'tools/list')
n = len(json.loads(b).get('result', {}).get('tools', [])) if s == 200 else 0
check(f'tools/list ({n} tools)', n > 10, b)
s, h, b = rpc(at, 'tools/call', {'name': 'csv_to_json', 'arguments': {'csv': 'a,b\n1,2'}})
res = json.loads(b).get('result', {}) if s == 200 else {}
out = json.loads(res['content'][0]['text']) if res.get('content') and res.get('isError') is False else {}
check('tools/call charged to key', s == 200 and out.get('rowCount') == 1, b)
rem1 = {k.lower(): v for k, v in h.items()}.get('x-api-credits-remaining')
check('credits header present', rem1 is not None, str(h))
s, h, b = rpc(None, 'tools/call', {'name': 'csv_to_json', 'arguments': {'csv': 'a\n1'}})
check('no token -> 401 (not run)', s == 401, b)
s, h, b = rpc('mcpat_bogus', 'tools/list')
check('bad token -> 401 invalid_token', s == 401 and 'invalid_token' in {k.lower(): v for k, v in h.items()}.get('www-authenticate', ''), f'{s} {h}')

# 7. refresh rotation
s, _, b = req('POST', tok_url, dict(grant_type='refresh_token', refresh_token=tk.get('refresh_token', ''), client_id=cl.get('client_id')), form=True)
tk2 = json.loads(b) if s == 200 else {}
check('refresh', s == 200 and tk2.get('access_token') and tk2['access_token'] != at, b)
s, _, b = req('POST', tok_url, dict(grant_type='refresh_token', refresh_token=tk.get('refresh_token', ''), client_id=cl.get('client_id')), form=True)
check('old refresh token rejected (rotation)', s == 400, b)
s, _, b = rpc(tk2.get('access_token', ''), 'tools/call', {'name': 'csv_to_json', 'arguments': {'csv': 'a,b\n1,2'}})
check('new access token works', s == 200 and '"isError": false' in json.dumps(json.loads(b).get('result', {})), b)

# 8. revocation
s, _, _ = req('POST', local(asm['revocation_endpoint']), dict(token=tk2.get('access_token', ''), client_id=cl.get('client_id')), form=True)
s2, _, b = rpc(tk2.get('access_token', ''), 'tools/list')
check('revoked token -> 401', s == 200 and s2 == 401, f'{s} {s2} {b}')

# 9. the open endpoint is unchanged
s, _, b = req('POST', BASE + '/', {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'})
check('open endpoint tools/list unchanged', s == 200 and '"tools"' in b, b)

print('FAILURES:', fails)
sys.exit(1 if fails else 0)
