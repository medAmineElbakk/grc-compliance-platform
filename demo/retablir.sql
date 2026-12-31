-- Annule la fraude simulée par falsifier.sql.
UPDATE control_results SET status = 'NON_COMPLIANT'
WHERE control_id = 'IAM-006' AND audit_id = (SELECT max(id) FROM audit_runs);
