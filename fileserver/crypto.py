import bchat_onionreq as onionreq
import nacl.encoding
import nacl.public
import os
import stat

from .web import app

# The server's long-term x25519 identity: every onion request to this server is encrypted to it, so
# it must not be readable by anyone but the file server user, and it must be backed up (losing it
# changes the server's onion identity).
LEGACY_KEY_FILE = "key_x25519"  # relative to the working directory, where old installs kept it
KEY_FILE = os.environ.get("BCHAT_FILESERVER_KEY", LEGACY_KEY_FILE)


def load_or_create_privkey(path):
    """
    Loads the x25519 private key from `path`, generating and storing a new one if it does not exist
    yet.  Creation is atomic (O_EXCL) so that concurrently starting workers cannot each generate a
    key and overwrite each other's.
    """
    for attempt in range(2):
        try:
            with open(path, "rb") as f:
                key = f.read()
        except FileNotFoundError:
            pass
        else:
            if len(key) != 32:
                raise RuntimeError(
                    "Invalid {}: expected 32 bytes, not {} bytes".format(path, len(key))
                )
            mode = stat.S_IMODE(os.stat(path).st_mode)
            if mode & 0o077:
                app.logger.error(
                    "%s is mode %o: the server private key must not be group- or world-readable. "
                    "Fix it with: chmod 600 %s",
                    path,
                    mode,
                    path,
                )
            return nacl.public.PrivateKey(key)

        # BChat apps have this server's public key built in, so silently generating a new one when
        # an install is moved to a new key location (e.g. the systemd unit's StateDirectory) would
        # break every app.  Refuse when the key would be new but the old default location has one.
        if os.path.abspath(path) != os.path.abspath(LEGACY_KEY_FILE) and os.path.exists(
            LEGACY_KEY_FILE
        ):
            raise RuntimeError(
                "{} does not exist, but an existing server key was found at {}.  Generating a new "
                "key would change the server identity that BChat apps have built in: copy the "
                "existing key to {} (mode 600) instead.".format(
                    path, os.path.abspath(LEGACY_KEY_FILE), path
                )
            )

        privkey = nacl.public.PrivateKey.generate()
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            # Another worker created it between our read and our create; go around and read it.
            continue
        with os.fdopen(fd, "wb") as f:
            f.write(privkey.encode())
            f.flush()
            os.fsync(f.fileno())
        app.logger.warning("Generated a new server private key in %s; back this file up!", path)
        return privkey

    raise RuntimeError("Failed to load or create {}".format(path))


privkey = load_or_create_privkey(KEY_FILE)

_junk_parser = onionreq.Parser(privkey=privkey.encode(), pubkey=privkey.public_key.encode())
parse_junk = _junk_parser.parse_junk

app.logger.info(
    "File server pubkey: {}".format(
        privkey.public_key.encode(encoder=nacl.encoding.HexEncoder).decode()
    )
)
