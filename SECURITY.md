# Security

ApiIjaza is a local, read-only auditor. It makes no network calls and never prints secret values found in a plan.

If you find a way for a plan file to make it execute code, leak a secret value into output, or crash in a way that hides findings, please open a GitHub issue without including any real secret. Rotate any real credential that was ever pasted into a plan.
