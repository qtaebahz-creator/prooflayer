"""Phase42 strict validation of a disconnected rootless nginx candidate."""
from __future__ import annotations
import re
from pathlib import Path
IMAGE_ID=re.compile(r'^sha256:[0-9a-f]{64}$')
BASE_REF=re.compile(r'^nginx:stable-alpine@sha256:[0-9a-f]{64}$')

def validate_image(info, expected_id):
    if not isinstance(info,list) or len(info)!=1 or not isinstance(info[0],dict):
        raise ValueError('invalid docker inspect response')
    item=info[0]
    if not isinstance(expected_id,str) or not IMAGE_ID.fullmatch(expected_id) or item.get('Id')!=expected_id:
        raise ValueError('image identity mismatch')
    config=item.get('Config') or {}
    labels=config.get('Labels') or {}
    if config.get('User')!='101:101':
        raise ValueError('candidate must default to exact nonroot user 101:101')
    if labels.get('org.prooflayer.phase42.scope')!='disposable-rootless-probe-only':
        raise ValueError('image scope label missing')
    if not BASE_REF.fullmatch(labels.get('org.prooflayer.phase42.base-ref','')):
        raise ValueError('image requires immutable base digest')
    return labels['org.prooflayer.phase42.base-ref']

def validate_runtime(info, expected_id):
    if not isinstance(info,list) or len(info)!=1 or not isinstance(info[0],dict):
        raise ValueError('missing runtime inspection')
    c=info[0]
    if c.get('Image')!=expected_id:raise ValueError('container image mismatch')
    host=c.get('HostConfig') or {}
    if host.get('ReadonlyRootfs') is not True:raise ValueError('rootfs must be read-only')
    if host.get('NetworkMode')!='none':raise ValueError('network must be disabled')
    if 'ALL' not in (host.get('CapDrop') or []):raise ValueError('capabilities must be dropped')
    if not any(str(opt).split(':')[0]=='no-new-privileges' and (':' not in str(opt) or str(opt).endswith(':true')) for opt in (host.get('SecurityOpt') or [])):
        raise ValueError('no-new-privileges required')
    if host.get('Privileged') is not False:raise ValueError('privileged container rejected')
    if host.get('Binds'):raise ValueError('host-mounted data forbidden for probe')
    if host.get('PortBindings'):raise ValueError('published ports forbidden')
    tmpfs=host.get('Tmpfs') or {}
    if '/tmp' not in tmpfs:raise ValueError('tmpfs required for temporary pid')
    if (c.get('Config') or {}).get('User')!='101:101':raise ValueError('running user mismatch')
    return True

def check_source(root:Path):
    dockerfile=(root/'milestones/phase42/Dockerfile.nginx-rootless-candidate').read_text(encoding='utf8')
    if 'USER 101:101' not in dockerfile or 'COPY milestones/phase42/probe.conf' not in dockerfile:
        raise ValueError('rootless Dockerfile constraints missing')
    probe=(root/'milestones/phase42/probe.conf').read_text(encoding='utf8')
    if 'ssl_certificate' in probe or 'proxy_pass' in probe:
        raise ValueError('probe must not access secrets or application network')
    for directive in ('client_body_temp_path', 'proxy_temp_path', 'fastcgi_temp_path', 'uwsgi_temp_path', 'scgi_temp_path'):
        if not re.search(r'(?m)^\s*'+directive+r'\s+/tmp/[\w-]+\s*;', probe):
            raise ValueError('probe temp directory must reside in isolated /tmp tmpfs: '+directive)
    conf=(root/'milestones/phase42/nginx.conf').read_bytes()
    if conf != (root/'milestones/phase40/nginx.conf').read_bytes():
        raise ValueError('candidate changed validated TLS configuration')
    return True
