
# CloudGuard Security Control Mapping
# Framework mappings are indicative, not compliance certifications.

CONTROL_MAPPING = {

    # ---------- NETWORK SECURITY ----------

    "CG-NET-001": {
        "iso27001": ["A.8.20"],
        "nist80053": ["AC-4", "SC-7"],
        "cis_controls": ["12.2"]
    },

    "CG-NET-002": {
        "iso27001": ["A.8.20"],
        "nist80053": ["AC-4", "SC-7"],
        "cis_controls": ["12.2"]
    },

    # ---------- S3 SECURITY ----------

    "CG-S3-001": {
        "iso27001": ["A.8.3", "A.8.20"],
        "nist80053": ["AC-3", "AC-4"],
        "cis_controls": ["3.3"]
    },

    "CG-S3-002": {
        "iso27001": ["A.8.24"],
        "nist80053": ["SC-28"],
        "cis_controls": ["3.11"]
    },

    "CG-S3-003": {
        "iso27001": ["A.8.13"],
        "nist80053": ["CP-9"],
        "cis_controls": ["11.2"]
    },

    "CG-S3-004": {
        "iso27001": ["A.8.15"],
        "nist80053": ["AU-2", "AU-12"],
        "cis_controls": ["8.2"]
    },

    # ---------- IAM SECURITY ----------

    "CG-IAM-001": {
        "iso27001": ["A.8.5"],
        "nist80053": ["IA-2"],
        "cis_controls": ["6.3"]
    },

    "CG-IAM-002": {
        "iso27001": ["A.5.17"],
        "nist80053": ["IA-5"],
        "cis_controls": ["5.2"]
    },

    "CG-IAM-003": {
        "iso27001": ["A.8.2"],
        "nist80053": ["AC-6"],
        "cis_controls": ["6.8"]
    },

    # ---------- EC2 SECURITY ----------

    "CG-EC2-001": {
        "iso27001": ["A.8.20"],
        "nist80053": ["SC-7"],
        "cis_controls": ["12.2"]
    },

    "CG-EC2-002": {
        "iso27001": ["A.8.24"],
        "nist80053": ["SC-28"],
        "cis_controls": ["3.11"]
    },

    "CG-EC2-003": {
        "iso27001": ["A.8.9"],
        "nist80053": ["CM-6"],
        "cis_controls": ["4.1"]
    },

    # ---------- CLOUDTRAIL SECURITY ----------

    "CG-LOG-001": {
        "iso27001": ["A.8.15"],
        "nist80053": ["AU-2", "AU-12"],
        "cis_controls": ["8.2"]
    },

    "CG-LOG-002": {
        "iso27001": ["A.8.15"],
        "nist80053": ["AU-2", "AU-12"],
        "cis_controls": ["8.2"]
    },

    "CG-LOG-003": {
        "iso27001": ["A.8.15"],
        "nist80053": ["AU-9"],
        "cis_controls": ["8.3"]
    }
}


def get_control_mapping(check_id):
    """
    Return compliance control mappings for a CloudGuard check.
    """
    return CONTROL_MAPPING.get(
        check_id,
        {
            "iso27001": [],
            "nist80053": [],
            "cis_controls": []
        }
    )


if __name__ == "__main__":

    print("===== CLOUDGUARD CONTROL MAPPING TEST =====")

    test_check = "CG-NET-001"

    mapping = get_control_mapping(test_check)

    print(f"Check ID: {test_check}")
    print(f"ISO 27001: {mapping['iso27001']}")
    print(f"NIST 800-53: {mapping['nist80053']}")
    print(f"CIS Controls: {mapping['cis_controls']}")
    print(f"Total mapped checks: {len(CONTROL_MAPPING)}")
