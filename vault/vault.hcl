ui = true
disable_mlock = true
api_addr = "http://127.0.0.1:8200"

storage "file" {
  path = "/vault/file"
}

listener "tcp" {
  address = "0.0.0.0:8200"
  # TLS is disabled only because Compose binds this port to localhost.
  tls_disable = true
}
