"""hacvsp ui: local-first web dashboard for engagement triage and status.

stdlib-only: ThreadingHTTPServer + server-rendered HTML + one vendored CSS.
Binds 127.0.0.1 by default. Signing is a terminal wallet action through
`hacvsp sign` and `cast`, never through the HTTP server.
"""
