---
# Integration acceptance playbooks (spec §18, criteria A01-A20). These RUN
# ONLY against explicitly inventoried disposable VMs. They are NOT executed
# in controller-only CI; every criterion executed from this directory is
# recorded in docs/implementation-status.md with its result. Missing
# execution is recorded as pending verification, never as success.
#
# Fixture data exclusively uses documentation-only addresses
# (203.0.113.0/24, 2001:db8::/32) and clearly fake hosts.
