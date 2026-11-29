"""Strict Phase43 source and local Docker metadata preflight."""
from __future__ import annotations
from pathlib import Path
import re
IMAGE_RE=re.compile(r"sha256:[a-f0-9]{64}\Z")
BASE_RE=re.compile(r"nginx:stable-alpine@sha256:[a-f0-9]{64}\Z")

def require_image(info):
    if not isinstance(info,list) or len(info)!=1 or not isinstance(info[0],dict):
        raise ValueError('invalid local Docker image inspection')
    image=info[0]; image_id=image.get('Id')
    conf=image.get('Config') or {}; labels=conf.get('Labels') or {}
    if not isinstance(image_id,str) or not IMAGE_RE.fullmatch(image_id):
        raise ValueError('invalid Docker image ID')
    if conf.get('User')!='101:101':
        raise ValueError('Nginx image must default to 101:101')
    if labels.get('org.prooflayer.phase43.scope')!='disposable-rootless-https-only':
        raise ValueError('Phase43 candidate scope label missing')
    base=labels.get('org.prooflayer.phase43.base-ref','')
    if not BASE_RE.fullmatch(base):
        raise ValueError('complete pinned base digest required')
    return image_id,base

def require_source(root):
    root=Path(root)
    docker=(root/'milestones/phase43/Dockerfile.nginx-rootless-https').read_text(encoding='utf8')
    conf=(root/'milestones/phase43/nginx.conf').read_bytes()
    if conf!=(root/'milestones/phase42/nginx.conf').read_bytes():
        raise ValueError('Phase43 changed the previously tested HTTPS configuration')
    for token in ('USER 101:101','COPY milestones/phase43/nginx.conf /etc/nginx/nginx.conf',
                  'org.prooflayer.phase43.base-ref'):
        if token not in docker:raise ValueError('incomplete Phase43 Dockerfile: '+token)
    if 'COPY ' in docker and ('key.pem' in docker or 'cert.pem' in docker):
        raise ValueError('TLS key may never be baked into image')
    runner=(root/'scripts/run-phase43-rootless-regression.py').read_text(encoding='utf8')
    for token in ("'--cap-drop','ALL'", "'--cap-add','CHOWN'", "'--network','none'", 
                  "'--phase43-rootless-https'", "phase43_tls:/etc/caddy/certs:ro",
                  "'PASS PHASE43_NONROOT_TLS_KEY_AND_RUNTIME_POLICY'", "'docker','volume','rm'"):
        if token not in runner:raise ValueError('Phase43 runtime fixture missing: '+token)
    return True
