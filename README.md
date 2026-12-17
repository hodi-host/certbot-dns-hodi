# certbot-dns-hodi

[Certbot](https://certbot.eff.org) plugin for the DNS-01 challenge with
[Hodi](https://hodi.host): Let's Encrypt certificates, wildcards included, for domains whose
DNS is managed at Hodi. It creates the `_acme-challenge` TXT record through the
[Hodi API](https://hodi.host/api/), then removes it.

Which domains: a domain registered at Hodi, or the main domain of a Hodi hosting account. The
domain must use Hodi's name servers.

Using acme.sh or lego, or certbot installed with snap? See
[acme-dns-hodi](https://github.com/hodi-host/acme-dns-hodi).

## Install

```sh
pip install certbot-dns-hodi
```

Install it in the same Python environment as certbot (`certbot plugins` should list
`dns-hodi`). A certbot installed with **snap** does not see pip packages: use the hook of
[acme-dns-hodi](https://github.com/hodi-host/acme-dns-hodi) there.

## Credentials

Create an API key with **change** access on [hodi.host/api/keys/](https://hodi.host/api/keys/).
To limit it, tick only the domains (or the hosting) it is for. Then:

```ini
# /etc/letsencrypt/hodi.ini
dns_hodi_api_key = hodi_sk_...
```

```sh
chmod 600 /etc/letsencrypt/hodi.ini
```

## Use

```sh
certbot certonly \
  --authenticator dns-hodi \
  --dns-hodi-credentials /etc/letsencrypt/hodi.ini \
  -d example.com -d '*.example.com'
```

| Option | Meaning |
| --- | --- |
| `--dns-hodi-credentials` | Credentials file (required). |
| `--dns-hodi-propagation-seconds` | Seconds to wait before Let's Encrypt checks the record. Default 60. |

certbot stores both with the certificate, so `certbot renew` needs nothing more.

## Docker

```sh
docker run --rm -it \
  -v /etc/letsencrypt:/etc/letsencrypt \
  --entrypoint sh certbot/certbot -c \
  "pip install certbot-dns-hodi && certbot certonly --authenticator dns-hodi \
   --dns-hodi-credentials /etc/letsencrypt/hodi.ini -d example.com"
```

## Notes

- Changes are locked on the zone serial: when two records go in at once (`example.com` and
  `*.example.com`) or the zone changes meanwhile, the plugin reads the zone again and retries.
- Only the TXT record holding the challenge value is ever removed. A failed clean-up is logged,
  never fatal.

## Français

Plugin Certbot pour le défi DNS-01 chez Hodi : certificats Let's Encrypt, wildcards compris,
pour les domaines dont le DNS est chez Hodi (domaine enregistré chez Hodi ou domaine principal
d'un hébergement Hodi, sur les serveurs de noms de Hodi). `pip install certbot-dns-hodi`, une
clé API avec le droit de modification créée sur
[hodi.host/api/keys/](https://hodi.host/api/keys/) dans un fichier `hodi.ini` (droits 600),
puis `certbot certonly --authenticator dns-hodi --dns-hodi-credentials hodi.ini -d exemple.fr`.

## Releasing

Bump `__version__` in `src/certbot_dns_hodi/__init__.py`, then tag `vX.Y.Z`: the `publish`
workflow tests, builds and uploads to PyPI through trusted publishing (no token).

## License

MIT
