import ssl
import urllib.error
import urllib.request

import certifi


def _extract_ssl_error(error):
    if isinstance(error, ssl.SSLCertVerificationError):
        return error
    reason = getattr(error, "reason", None)
    if isinstance(reason, ssl.SSLCertVerificationError):
        return reason
    return None


def _is_missing_local_issuer(error):
    ssl_error = _extract_ssl_error(error)
    if ssl_error is None:
        return False
    return "unable to get local issuer certificate" in str(ssl_error).lower()


def urlopen_with_ca_fallback(request, *, timeout_s):
    try:
        return urllib.request.urlopen(request, timeout=timeout_s)
    except Exception as err:
        if not _is_missing_local_issuer(err):
            raise

        context = ssl.create_default_context(cafile=certifi.where())
        return urllib.request.urlopen(request, timeout=timeout_s, context=context)
