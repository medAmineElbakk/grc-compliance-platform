# Format des preuves

Le connecteur `file` lit un objet JSON (ou YAML) par actif, placé dans
`config/evidence/` et référencé par `source.path` dans l'inventaire.
Les contrôles lisent ces objets par chemin pointé (`password_policy.min_length`).

Règles communes :

- **Champ absent = non évalué.** Une donnée inconnue doit être omise, jamais
  remplacée par une valeur par défaut : le contrôle passe en `NOT_EVALUATED`
  au lieu de produire une fausse non-conformité.
- Les types comptent : `true`/`false` pour les booléens, des nombres pour les
  seuils. Un type inattendu donne aussi `NOT_EVALUATED`.
- `_meta.collector` et `_meta.collected_at` (ISO 8601, UTC) sont recopiés dans
  la preuve de chaque résultat, pour la traçabilité.
- Taille maximale : 5 Mo par fichier.

Des exemples complets se trouvent dans `config/evidence/` (laboratoire fictif).

## Schémas par type d'actif

| Type | Collecteur fourni | Champs lus par les contrôles |
|---|---|---|
| `active_directory` | `collectors/windows/Collect-ADEvidence.ps1` | `password_policy.{min_length, complexity_enabled, lockout_threshold}`, `privileged_groups.domain_admins_count`, `accounts.{inactive_enabled_90d, privileged_without_mfa, password_never_expires}`, `krbtgt_password_age_days`, `guest_account_enabled` |
| `windows_server` | `collectors/windows/Collect-WindowsEvidence.ps1` | `os.eol`, `updates.missing_critical`, `firewall.{domain, private, public}`, `defender.{realtime, signatures_age_days}`, `smb1_enabled`, `rdp.{enabled, nla_required}`, `bitlocker.system_drive_encrypted`, `audit_policy.*` |
| `linux_server` | `collectors/linux/collect_linux_evidence.sh` | `os.eol`, `updates.security_pending`, `ssh.{permit_root_login, password_authentication}`, `firewall.enabled`, `auditd.enabled`, `time_sync.enabled`, `users.{uid0_accounts, empty_password_accounts}`, `disk_encryption` |
| `firewall` | export normalisé (manuel ou script éditeur) | `default_inbound_policy`, `rules[]` (`source`, `destination`, `port`, `action`, `enabled`), `management.{wan_access, https_only}`, `logging.remote_syslog`, `firmware.update_available` |
| `siem` | export via l'API du SIEM (lecture seule) | `retention_days`, `alerting_enabled`, `log_sources.*`, `agents.disconnected`, `last_rule_update_days` |
| `database` | requêtes SQL en lecture seule | `eol`, `tls.enforced`, `encryption_at_rest`, `authentication.{method, trust_entries}`, `public_network_access`, `backups.{last_success_hours, tested_restore_days}`, `audit_logging.enabled` |
| `cloud_account` | export d'un rôle d'audit en lecture seule | `root.{mfa_enabled, access_keys}`, `iam.{users_without_mfa, access_keys_older_90d}`, `storage.{public_buckets, buckets_unencrypted}`, `logging.audit_trail_enabled` |
| `web_application` | connecteur `web` (en direct) ou export | `https`, `http_redirects_to_https`, `tls.{version, certificate_days_remaining}`, `headers.*`, `server_banner_disclosed`, `cookies.{all_secure, all_httponly}` |

### Valeurs attendues dans les règles de pare-feu

- `source` et `destination` : écrire `any` pour « tout le monde ». Les autres
  notations (`*`, `0.0.0.0/0`) ne sont pas reconnues.
- `port` : un port (`443`), une liste (`80,443`), une plage (`20-25`) ou `any`.
  Un port absent ou illisible (alias comme `WEB_PORTS`) sur une règle active
  ouverte à tous rend NET-003 « non évalué », sauf si une autre règle prouve
  déjà l'écart.

## Limites connues des collecteurs

- **AD et MFA** : l'annuaire ne sait pas quels comptes utilisent la MFA. Passer
  `-PrivilegedWithoutMfa` depuis la solution MFA ; sinon IAM-006 reste non évalué.
- **Windows sans droits administrateur** : BitLocker et la stratégie d'audit sont
  omis (le script l'annonce).
- **Linux sans root** : `sshd -T` et `/etc/shadow` sont inaccessibles ; la
  configuration SSH est lue dans `sshd_config` (sans les fichiers inclus) et le
  contrôle des mots de passe vides est omis.
- **Fin de support (EOL)** : déterminée à partir d'une liste intégrée aux
  collecteurs, à tenir à jour. Version inconnue = champ omis.
