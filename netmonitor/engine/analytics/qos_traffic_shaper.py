"""
NetMonitor QoS (Quality of Service) Traffic Classifier
"""

from typing import Dict, Any, List

class QoSTrafficClassifier:
    DSCP_MAPPINGS = {
        0: ('BE', 'Best Effort', 0),
        10: ('AF11', 'Assured Forwarding 11', 1),
        12: ('AF12', 'Assured Forwarding 12', 1),
        14: ('AF13', 'Assured Forwarding 13', 1),
        18: ('AF21', 'Assured Forwarding 21', 2),
        20: ('AF22', 'Assured Forwarding 22', 2),
        22: ('AF23', 'Assured Forwarding 23', 2),
        26: ('AF31', 'Assured Forwarding 31', 3),
        28: ('AF32', 'Assured Forwarding 32', 3),
        30: ('AF33', 'Assured Forwarding 33', 3),
        34: ('AF41', 'Assured Forwarding 41', 4),
        36: ('AF42', 'Assured Forwarding 42', 4),
        38: ('AF43', 'Assured Forwarding 43', 4),
        46: ('EF', 'Expedited Forwarding (Voice)', 5),
        48: ('CS6', 'Network Control Routing', 6),
        56: ('CS7', 'Emergency Network Control', 7),
    }

    @classmethod
    def classify_dscp(cls, dscp_val: int) -> Dict[str, Any]:
        if dscp_val in cls.DSCP_MAPPINGS:
            tag, desc, class_id = cls.DSCP_MAPPINGS[dscp_val]
            return {'tag': tag, 'description': desc, 'class_id': class_id, 'known': True}
        return {'tag': f'DSCP_{dscp_val}', 'description': 'Custom DSCP Class', 'class_id': 0, 'known': False}
