# ssrf_payload_generator
Generate HTML/SVG payloads for testing Server-Side Request Forgery vulnerabilities

## Examples

```
$ python3 ssrf_payload_generator.py  -h
usage: ssrf_payload_generator.py [-h] [--domain DOMAIN [DOMAIN ...]] [--os {win,linux} [{win,linux} ...]] [--escape-quotes] [--output OUTPUT]

SSRF Payload Generator

options:
  -h, --help            show this help message and exit
  --domain DOMAIN [DOMAIN ...], -d DOMAIN [DOMAIN ...]
                        One or more domains or absolute URLs for remote payloads (e.g. <collab>.oastify.com example.com /favicon.ico)
  --os {win,linux} [{win,linux} ...], -s {win,linux} [{win,linux} ...]
                        Which OS local-file probes to include (default: both)
  --escape-quotes, -e   Escape all double quotes in the output (" → \" )
  --output OUTPUT, -o OUTPUT
                        Write payloads to this file instead of stdout
```
