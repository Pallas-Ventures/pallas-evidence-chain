# Security policy

This repository is a review candidate and has not undergone independent security assessment. Do not use it as an authentication or authorization mechanism.

Please do not publish exploit details or credentials in public issues. Report potential vulnerabilities privately through the repository's GitHub security advisory reporting feature if enabled; otherwise contact the repository maintainers through an existing private channel. No private reporting address is asserted here.

Threat model: detects modifications to an intact chain when its head digest is separately trusted. It does not prevent rewriting, prove authorship, encrypt content, detect all sensitive information, or provide complete DoS protection. See README for limits.