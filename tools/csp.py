#!/usr/bin/env python3
"""Recalcula a Política de Segurança de Conteúdo (CSP) de cada página.
Rode depois de editar qualquer <script> embutido:  python3 tools/csp.py
Cada script embutido entra na política pela sua impressão digital (sha256);
qualquer outro script (por exemplo, injetado num cadastro) é bloqueado pelo navegador."""
import base64, hashlib, re, pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
SUPA = 'https://ifttmkpmwcjsyoxofmry.supabase.co'
BASE = {
    'default-src': ["'self'"],
    'script-src': ["'self'", 'https://cdn.jsdelivr.net', 'https://challenges.cloudflare.com'],
    'style-src': ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com', 'https://cdn.jsdelivr.net'],
    'font-src': ["'self'", 'https://fonts.gstatic.com', 'data:'],
    'img-src': ["'self'", 'data:', 'blob:', SUPA, 'https://*.tile.openstreetmap.org'],
    'connect-src': ["'self'", SUPA, SUPA.replace('https', 'wss'), 'https://nominatim.openstreetmap.org', 'https://cdn.jsdelivr.net', 'https://challenges.cloudflare.com'],
    'frame-src': ['https://challenges.cloudflare.com'],
    'worker-src': ["'self'", 'blob:'],
    'manifest-src': ["'self'"],
    'media-src': ["'self'", 'blob:'],
    'object-src': ["'none'"],
    'base-uri': ["'self'"],
    'form-action': ["'self'"],
}
EXTRA = {  # o site de vendas usa o Pixel da Meta para medir campanhas
    'index.html': {'script-src': ['https://connect.facebook.net'], 'img-src': ['https://www.facebook.com'], 'connect-src': ['https://www.facebook.com', 'https://connect.facebook.net']},
}
META_RE = re.compile(r'\s*<meta http-equiv="Content-Security-Policy"[^>]*>\n?')
SCRIPT_RE = re.compile(r'<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>', re.S)

for f in sorted(ROOT.glob('*.html')):
    html = f.read_text(encoding='utf-8')
    html = META_RE.sub('\n', html, count=1)
    pol = {k: list(v) for k, v in BASE.items()}
    for k, v in EXTRA.get(f.name, {}).items(): pol[k] += v
    for body in SCRIPT_RE.findall(html):
        h = base64.b64encode(hashlib.sha256(body.encode('utf-8')).digest()).decode()
        pol['script-src'].append(f"'sha256-{h}'")
    csp = '; '.join(f"{k} {' '.join(v)}" for k, v in pol.items()) + '; upgrade-insecure-requests'
    meta = f'<meta http-equiv="Content-Security-Policy" content="{csp}">'
    html = re.sub(r'(<meta charset="[^"]*">)', lambda m: m.group(1) + '\n' + meta, html, count=1)
    f.write_text(html, encoding='utf-8')
    print(f'{f.name}: {len(SCRIPT_RE.findall(html))} script(s) embutido(s)')
