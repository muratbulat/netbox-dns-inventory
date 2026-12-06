"""Background jobs of the correlation engine (documented ``netbox.jobs.JobRunner`` API).

``CorrelationJob`` recomputes all associations (or those of one source). It is registered as a NetBox system job
with the interval of the ``correlation_interval`` setting (minutes, read at start-up; ``0`` disables the schedule).
"""

from __future__ import annotations

from typing import Any

from netbox.jobs import JobRunner, system_job

from netbox_dns_inventory.models import DNSSource

from .run import get_correlation_settings, recompute

__all__ = ("CorrelationJob", "enqueue_correlation")


class CorrelationJob(JobRunner):
    """Recompute IP associations, apply the load balancer mapping and refresh correlation findings."""

    class Meta:
        name = "DNS correlation"

    def run(self, *args: Any, **kwargs: Any) -> None:
        source = self.job.object if isinstance(self.job.object, DNSSource) else None
        result = recompute(source=source, log=self.logger)
        self.job.data = result.as_dict()


def enqueue_correlation(source: DNSSource | None = None, *, user: Any = None, immediate: bool = False) -> Any:
    """Enqueue (or with ``immediate`` run synchronously) a correlation of everything, or of one source's zones."""
    return CorrelationJob.enqueue(instance=source, user=user, immediate=immediate)


_interval = get_correlation_settings().interval
if _interval > 0:
    system_job(interval=_interval)(CorrelationJob)
