# Direct HTTPS access

Run the HTTPS reverse proxy on the same VPS as Peerstride. Once the proxy has a trusted certificate, open `https://<server-public-ip>/` or `https://<management-hostname>/` and sign in with the admin token. Keep the dashboard service on `127.0.0.1:18888` inside the VPS and use the proxy for external requests.

## Access by hostname

This Caddyfile assumes a dedicated host and a DNS name controlled by the operator. Replace `admin.example.net` in **both** places. Keep the HTTP and HTTPS ports available for certificate issuance and renewal, and leave the proxy admin API disabled if it is not needed. Integrate the site into an existing Caddy installation when sharing the host.

```caddyfile
{
    admin off
}

(peerstride_backend) {
    reverse_proxy 127.0.0.1:18888 {
        header_up Host 127.0.0.1:18888
        header_up Origin http://127.0.0.1:18888
        header_up X-Peerstride-Client {http.request.remote.host}
    }
}

https://admin.example.net {
    @read method GET HEAD
    @write {
        method POST
        header Origin https://admin.example.net
    }
    handle @read {
        import peerstride_backend
    }
    handle @write {
        request_body {
            max_size 4096
        }
        import peerstride_backend
    }
    handle {
        header Cache-Control no-store
        respond "Forbidden" 403
    }
}
```

The reverse proxy validates the external origin before translating it to the internal origin. It must overwrite `X-Peerstride-Client` with the directly connected client address. If this proxy is itself behind another proxy, derive the address only through a correctly configured trust boundary. Authentication uses the same admin token as the SSH entry point. Disable proxy logging of request bodies or authorization headers.

## Access by public IPv4 address

Use a Caddy version that supports ACME IP identifiers and certificate profiles. In the example above, replace both instances of `admin.example.net` with your actual public IPv4 address. Add `default_sni <server-public-ip>` to the global options block and add the following inside the HTTPS site block.

```caddyfile
tls {
    issuer acme https://acme-v02.api.letsencrypt.org/directory {
        profile shortlived
        disable_tlsalpn_challenge
    }
}
```

Allow inbound TCP 80 for the HTTP-01 challenge and TCP 443 for HTTPS. Keep Caddy's certificate storage persistent and leave automatic renewal enabled. Validate with `caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile`. After loading the proxy configuration, verify from a separate network that the console opens over HTTPS and the certificate covers the public IP. [Let's Encrypt IP certificates](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability) · [Caddy TLS options](https://caddyserver.com/docs/caddyfile/directives/tls) · [Caddy default SNI](https://caddyserver.com/docs/caddyfile/options#default_sni)
