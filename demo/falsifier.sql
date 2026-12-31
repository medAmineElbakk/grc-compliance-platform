-- Simule une fraude : un problème urgent du dernier contrôle devient « conforme ».
UPDATE control_results SET status = 'COMPLIANT'
WHERE control_id = 'IAM-006' AND audit_id = (SELECT max(id) FROM audit_runs);
