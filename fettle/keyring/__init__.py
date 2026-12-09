"""keyring-audit: what the desktop keyring holds, and which entries outlived their app.

The desktop keyring here is the freedesktop Secret Service (``org.freedesktop.secrets``)
on the invoking user's session bus: GNOME Keyring, KWallet's secret service, or
KeePassXC when it provides one. Kernel keyrings (``keyctl``) are a different thing and
are not read.

Three rules hold the whole package together:

* **No secret value is ever requested.** Only the ``org.freedesktop.DBus.Properties``
  ``GetAll`` method is called on Secret Service objects (see :mod:`.busctl`), and the
  secret is not a property. ``GetSecret``, ``SearchItems``, ``Unlock`` and ``Delete`` are
  never called, and ``secret-tool search`` is never run, because it prints the secret.
* **Metadata is untrusted.** Applications choose their own labels and attributes, and
  some put tokens in them. Only a short allowlist of attribute values is kept, and every
  kept string goes through :func:`.model.clean` (see that module).
* **Nothing is deleted.** The audit says which entries belong to applications it could
  not find installed and how to remove them by hand. "Could not find" is not proof the
  application is gone, so each one is a review candidate, never an orphan.
"""
