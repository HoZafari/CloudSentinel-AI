# Expanded static exposure checks

The scanner now checks public IPv6 and IPv4 ingress, ranges covering SSH/RDP, and all-protocol public rules. It distinguishes explicit IAM Deny from Allow, flags broad exclusion statements and service wildcards. It remains a conservative static scanner, not an IAM policy simulator or complete Terraform provider model. Effective access requires evaluating conditions, permissions boundaries, SCPs, resource policies and network topology. Missing or unknown coverage must be reviewed before deployment.

Run pytest tests/test_exposure.py.
