# Optional HTTPS access

Peerstride's default management entry point is the SSH forward. An HTTPS reverse proxy is useful for managing the gateway from a phone or an off-site browser. Keep the management binary on loopback. Terminate trusted TLS in the reverse proxy and expose only that proxy's HTTPS listener.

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

For a public IP literal, use an ACME client that supports an IP identifier and the issuer's short-lived certificate profile. On Caddy versions that support it, set the site's issuer to Let's Encrypt with `profile shortlived` and configure a default SNI for IP-address connections. Validate the configuration, externally verify the certificate covers the IP and keep certificate state persistent across restarts. [Let's Encrypt IP certificates](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability) · [Caddy TLS options](https://caddyserver.com/docs/caddyfile/directives/tls)
