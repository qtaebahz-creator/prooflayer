// Phase36 research-only Caddy entrypoint. All imported modules are explicit.
// Never add modules/standard without rechecking linked go-jose/v3 imports.
package main

import (
    caddycmd "github.com/caddyserver/caddy/v2/cmd"
    _ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
    _ "github.com/caddyserver/caddy/v2/modules/caddyhttp"
    _ "github.com/caddyserver/caddy/v2/modules/caddyhttp/encode"
    _ "github.com/caddyserver/caddy/v2/modules/caddyhttp/headers"
    _ "github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
    _ "github.com/caddyserver/caddy/v2/modules/caddytls"
)
func main() { caddycmd.Main() }
