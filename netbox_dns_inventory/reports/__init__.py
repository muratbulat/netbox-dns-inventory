"""Reports: unused-record candidates, consistency findings, the findings workflow and exports (docs/reports.md).

Report rules are evaluated per zone with a fixed number of SQL statements (:func:`run_zone_reports`), right after the
correlation of a zone and on a schedule (:class:`~netbox_dns_inventory.reports.jobs.ReportJob`). They only ever write
``DNSFinding`` rows, with raw SQL, so evaluations never create ``ObjectChange`` rows; operator actions (keep, removal
candidate, assignment) go through model saves and are change-logged.

The package imports NetBox models: import it only after Django is set up.
"""
