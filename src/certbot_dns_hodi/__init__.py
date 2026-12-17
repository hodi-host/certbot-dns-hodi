"""
The `~certbot_dns_hodi._internal.dns_hodi` plugin automates the dns-01 challenge
(``--authenticator dns-hodi``) for domains whose DNS is managed at Hodi
(https://hodi.host), by creating, then removing, TXT records through the Hodi API.

Named Arguments
---------------
========================================  =====================================
``--dns-hodi-credentials``                Hodi credentials INI file (Required)
``--dns-hodi-propagation-seconds``        Seconds to wait for DNS propagation
                                          before asking the ACME server to
                                          verify the record. (Default: 60)
========================================  =====================================

Credentials
-----------
An API key with change access, created on https://hodi.host/api/keys/:

.. code-block:: ini

   dns_hodi_api_key = hodi_sk_...

Examples
--------
.. code-block:: bash

   certbot certonly --authenticator dns-hodi \\
     --dns-hodi-credentials ~/.secrets/certbot/hodi.ini \\
     -d example.com -d '*.example.com'
"""

__version__ = "1.0.1"
