from .elastic import ElasticBackend
from .splunk import SplunkBackend
from .defender import DefenderBackend
from .sentinelone import SentinelOneBackend
from .qradar import QRadarBackend

__all__ = [
    "ElasticBackend",
    "SplunkBackend",
    "DefenderBackend",
    "SentinelOneBackend",
    "QRadarBackend",
]

BACKENDS = {
    "elastic": ElasticBackend,
    "splunk": SplunkBackend,
    "defender": DefenderBackend,
    "sentinelone": SentinelOneBackend,
    "qradar": QRadarBackend,
}
