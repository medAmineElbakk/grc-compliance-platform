# Catalogue des contrôles

Document généré à partir de `policies/controls/*.yaml` : c'est la base de la revue des règles (partie 03).
Toute modification se fait dans les fichiers YAML ; ce document se régénère ensuite.

> Les correspondances avec les référentiels sont **indicatives**. Elles servent à l'analyse d'écarts
> et ne valent ni certification ni avis juridique. Points à valider en priorité :
> les libellés retenus pour la loi 05-20 (thèmes, pas des articles) et l'applicabilité de
> HIPAA au périmètre réel de l'organisation.

**65 contrôles**, répartis par type d'actif.

## active_directory (9)

| ID | Contrôle | Critère de conformité | Gravité | Référentiels |
|---|---|---|---|---|
| IAM-001 | Longueur minimale des mots de passe | `password_policy.min_length` gte `12` | Élevée | iso27001: A.5.17<br>nist_csf: PR.AA-01<br>law_09_08: Art. 23<br>hipaa: 164.308(a)(5)(ii)(D) |
| IAM-002 | Complexité des mots de passe activée | `password_policy.complexity_enabled` is_true | Moyenne | iso27001: A.5.17<br>nist_csf: PR.AA-01<br>hipaa: 164.308(a)(5)(ii)(D) |
| IAM-003 | Verrouillage des comptes après échecs répétés | `password_policy.lockout_threshold` gte `1` **ET** `password_policy.lockout_threshold` lte `10` | Élevée | iso27001: A.8.5<br>nist_csf: PR.AA-03<br>hipaa: 164.308(a)(5)(ii)(C) |
| IAM-004 | Nombre limité d'administrateurs du domaine | `privileged_groups.domain_admins_count` lte `5` | Élevée | iso27001: A.8.2, A.5.18<br>nist_csf: PR.AA-05<br>law_09_08: Art. 23<br>law_05_20: Gestion des accès privilégiés<br>hipaa: 164.312(a)(1) |
| IAM-005 | Absence de comptes actifs inutilisés depuis 90 jours | `accounts.inactive_enabled_90d` eq `0` | Moyenne | iso27001: A.5.18<br>nist_csf: PR.AA-01<br>law_09_08: Art. 23<br>hipaa: 164.308(a)(4) |
| IAM-006 | MFA sur tous les comptes à privilèges | `accounts.privileged_without_mfa` eq `0` | Critique | iso27001: A.8.5<br>nist_csf: PR.AA-03<br>law_05_20: Authentification forte<br>hipaa: 164.312(d) |
| IAM-007 | Rotation du mot de passe du compte krbtgt | `krbtgt_password_age_days` lte `180` | Moyenne | iso27001: A.8.5<br>nist_csf: PR.AA-01 |
| IAM-008 | Compte Invité désactivé | `guest_account_enabled` is_false | Moyenne | iso27001: A.5.15<br>nist_csf: PR.AA-05<br>hipaa: 164.312(a)(2)(i) |
| IAM-009 | Pas de mot de passe sans expiration | `accounts.password_never_expires` eq `0` | Faible | iso27001: A.5.17<br>nist_csf: PR.AA-01 |

## firewall (7)

| ID | Contrôle | Critère de conformité | Gravité | Référentiels |
|---|---|---|---|---|
| NET-001 | Politique entrante par défaut : refus | `default_inbound_policy` eq `deny` | Critique | iso27001: A.8.20, A.8.22<br>nist_csf: PR.IR-01<br>law_05_20: Sécurité des réseaux<br>hipaa: 164.312(e)(1) |
| NET-002 | Aucune règle « any-any » autorisée | `rules` none_match `{'source': 'any', 'destination': 'any', 'action': 'allow', 'enabled': True}` | Critique | iso27001: A.8.20<br>nist_csf: PR.IR-01<br>law_05_20: Sécurité des réseaux |
| NET-003 | Services sensibles non exposés à Internet | `rules` none_match `{'source': 'any', 'port': {'covers': [21, 23, 445, 3389]}, 'action': 'allow', 'enabled': True}` | Élevée | iso27001: A.8.20, A.8.21<br>nist_csf: PR.IR-01 |
| NET-004 | Administration inaccessible depuis l'interface WAN | `management.wan_access` is_false | Élevée | iso27001: A.8.2, A.8.20<br>nist_csf: PR.AA-05 |
| NET-005 | Interface d'administration en HTTPS uniquement | `management.https_only` is_true | Moyenne | iso27001: A.8.24<br>nist_csf: PR.DS-02 |
| NET-006 | Journaux du pare-feu envoyés à un serveur distant | `logging.remote_syslog` is_true | Moyenne | iso27001: A.8.15<br>nist_csf: PR.PS-04, DE.CM-01<br>law_05_20: Journalisation<br>hipaa: 164.312(b) |
| NET-007 | Micrologiciel à jour | `firmware.update_available` is_false | Élevée | iso27001: A.8.8<br>nist_csf: PR.PS-02, ID.RA-01 |

## siem (5)

| ID | Contrôle | Critère de conformité | Gravité | Référentiels |
|---|---|---|---|---|
| LOG-001 | Rétention des journaux d'au moins 12 mois | `retention_days` gte `365` | Moyenne | iso27001: A.8.15<br>nist_csf: PR.PS-04<br>law_05_20: Journalisation |
| LOG-002 | Alertes de sécurité activées | `alerting_enabled` is_true | Élevée | iso27001: A.8.16<br>nist_csf: DE.AE-03, DE.CM-01<br>hipaa: 164.308(a)(1)(ii)(D) |
| LOG-003 | Toutes les sources critiques sont collectées | `log_sources` all_true | Élevée | iso27001: A.8.15, A.8.16<br>nist_csf: DE.CM-01, DE.CM-09<br>hipaa: 164.312(b) |
| LOG-004 | Aucun agent de collecte déconnecté | `agents.disconnected` eq `0` | Moyenne | iso27001: A.8.16<br>nist_csf: DE.CM-09 |
| LOG-005 | Règles de détection mises à jour depuis moins de 30 jours | `last_rule_update_days` lte `30` | Faible | iso27001: A.8.16<br>nist_csf: DE.AE-03 |

## linux_server (10)

| ID | Contrôle | Critère de conformité | Gravité | Référentiels |
|---|---|---|---|---|
| SYS-L01 | Connexion SSH root interdite | `ssh.permit_root_login` eq `no` | Élevée | iso27001: A.8.2, A.8.5<br>nist_csf: PR.AA-05<br>hipaa: 164.312(a)(2)(i) |
| SYS-L02 | Authentification SSH par mot de passe désactivée | `ssh.password_authentication` is_false | Moyenne | iso27001: A.8.5<br>nist_csf: PR.AA-03 |
| SYS-L03 | Aucune mise à jour de sécurité en attente | `updates.security_pending` eq `0` | Élevée | iso27001: A.8.8<br>nist_csf: PR.PS-02, ID.RA-01<br>law_05_20: Gestion des vulnérabilités |
| SYS-L04 | Système d'exploitation encore supporté | `os.eol` is_false | Critique | iso27001: A.8.8<br>nist_csf: PR.PS-02 |
| SYS-L05 | Pare-feu local actif | `firewall.enabled` is_true | Élevée | iso27001: A.8.20<br>nist_csf: PR.IR-01 |
| SYS-L06 | Audit système (auditd) actif | `auditd.enabled` is_true | Moyenne | iso27001: A.8.15<br>nist_csf: PR.PS-04<br>hipaa: 164.312(b) |
| SYS-L07 | Synchronisation horaire active | `time_sync.enabled` is_true | Faible | iso27001: A.8.17<br>nist_csf: PR.PS-04 |
| SYS-L08 | Un seul compte UID 0 | `users.uid0_accounts` count_lte `1` | Élevée | iso27001: A.8.2<br>nist_csf: PR.AA-05 |
| SYS-L09 | Aucun compte sans mot de passe | `users.empty_password_accounts` eq `0` | Critique | iso27001: A.5.17<br>nist_csf: PR.AA-01<br>hipaa: 164.312(d) |
| SYS-L10 | Chiffrement du disque (données sensibles) *(applicabilité conditionnelle)* | `disk_encryption` is_true | Élevée | iso27001: A.8.24<br>nist_csf: PR.DS-01<br>law_09_08: Art. 23<br>hipaa: 164.312(a)(2)(iv) |

## windows_server (9)

| ID | Contrôle | Critère de conformité | Gravité | Référentiels |
|---|---|---|---|---|
| SYS-W01 | Aucune mise à jour critique manquante | `updates.missing_critical` eq `0` | Élevée | iso27001: A.8.8<br>nist_csf: PR.PS-02, ID.RA-01<br>law_05_20: Gestion des vulnérabilités |
| SYS-W02 | Pare-feu Windows actif sur tous les profils | `firewall` all_true | Élevée | iso27001: A.8.20<br>nist_csf: PR.IR-01 |
| SYS-W03 | Antimalware avec protection en temps réel | `defender.realtime` is_true | Élevée | iso27001: A.8.7<br>nist_csf: DE.CM-09<br>hipaa: 164.308(a)(5)(ii)(B) |
| SYS-W04 | Signatures antimalware de moins de 7 jours | `defender.signatures_age_days` lte `7` | Moyenne | iso27001: A.8.7<br>nist_csf: DE.CM-09 |
| SYS-W05 | SMBv1 désactivé | `smb1_enabled` is_false | Élevée | iso27001: A.8.9<br>nist_csf: PR.PS-01 |
| SYS-W06 | RDP protégé par NLA (ou désactivé) | `rdp.enabled` is_false **OU** `rdp.nla_required` is_true | Moyenne | iso27001: A.8.5<br>nist_csf: PR.AA-03 |
| SYS-W07 | Stratégie d'audit complète | `audit_policy` all_true | Moyenne | iso27001: A.8.15<br>nist_csf: PR.PS-04<br>hipaa: 164.312(b) |
| SYS-W08 | Chiffrement BitLocker (données sensibles) *(applicabilité conditionnelle)* | `bitlocker.system_drive_encrypted` is_true | Élevée | iso27001: A.8.24<br>nist_csf: PR.DS-01<br>law_09_08: Art. 23<br>hipaa: 164.312(a)(2)(iv) |
| SYS-W09 | Système d'exploitation encore supporté | `os.eol` is_false | Critique | iso27001: A.8.8<br>nist_csf: PR.PS-02 |

## database (9)

| ID | Contrôle | Critère de conformité | Gravité | Référentiels |
|---|---|---|---|---|
| DB-001 | Connexions chiffrées (TLS) obligatoires | `tls.enforced` is_true | Élevée | iso27001: A.8.24<br>nist_csf: PR.DS-02<br>law_09_08: Art. 23<br>hipaa: 164.312(e)(1), 164.312(e)(2)(ii) |
| DB-002 | Chiffrement au repos (données sensibles) *(applicabilité conditionnelle)* | `encryption_at_rest` is_true | Élevée | iso27001: A.8.24<br>nist_csf: PR.DS-01<br>law_09_08: Art. 23<br>hipaa: 164.312(a)(2)(iv) |
| DB-003 | Aucune authentification « trust » | `authentication.trust_entries` eq `0` | Critique | iso27001: A.8.5<br>nist_csf: PR.AA-03<br>hipaa: 164.312(d) |
| DB-004 | Méthode d'authentification robuste | `authentication.method` in `['scram-sha-256', 'cert', 'gss', 'ldap']` | Moyenne | iso27001: A.8.5<br>nist_csf: PR.AA-03 |
| DB-005 | Base non exposée publiquement | `public_network_access` is_false | Critique | iso27001: A.8.20, A.8.22<br>nist_csf: PR.IR-01<br>law_09_08: Art. 23 |
| DB-006 | Sauvegarde réussie dans les dernières 24 h | `backups.last_success_hours` lte `24` | Élevée | iso27001: A.8.13<br>nist_csf: PR.DS-11<br>hipaa: 164.308(a)(7)(ii)(A) |
| DB-007 | Restauration testée depuis moins de 6 mois | `backups.tested_restore_days` lte `180` | Moyenne | iso27001: A.8.13<br>nist_csf: PR.DS-11<br>hipaa: 164.308(a)(7)(ii)(D) |
| DB-008 | Journalisation d'audit activée | `audit_logging.enabled` is_true | Moyenne | iso27001: A.8.15<br>nist_csf: PR.PS-04<br>law_09_08: Art. 23<br>hipaa: 164.312(b) |
| DB-009 | Version du moteur encore supportée | `eol` is_false | Élevée | iso27001: A.8.8<br>nist_csf: PR.PS-02 |

## cloud_account (7)

| ID | Contrôle | Critère de conformité | Gravité | Référentiels |
|---|---|---|---|---|
| CLD-001 | MFA sur le compte racine | `root.mfa_enabled` is_true | Critique | iso27001: A.8.5, A.8.2<br>nist_csf: PR.AA-03<br>hipaa: 164.312(d) |
| CLD-002 | Aucune clé d'accès sur le compte racine | `root.access_keys` eq `0` | Critique | iso27001: A.8.2<br>nist_csf: PR.AA-05 |
| CLD-003 | MFA pour tous les utilisateurs IAM | `iam.users_without_mfa` eq `0` | Élevée | iso27001: A.8.5<br>nist_csf: PR.AA-03<br>hipaa: 164.312(d) |
| CLD-004 | Aucun stockage objet public | `storage.public_buckets` eq `0` | Critique | iso27001: A.8.12, A.5.15<br>nist_csf: PR.DS-01<br>law_09_08: Art. 23<br>hipaa: 164.312(a)(1) |
| CLD-005 | Stockage objet chiffré | `storage.buckets_unencrypted` eq `0` | Élevée | iso27001: A.8.24<br>nist_csf: PR.DS-01<br>law_09_08: Art. 23<br>hipaa: 164.312(a)(2)(iv) |
| CLD-006 | Journal d'audit du compte activé | `logging.audit_trail_enabled` is_true | Élevée | iso27001: A.8.15<br>nist_csf: PR.PS-04<br>hipaa: 164.312(b) |
| CLD-007 | Clés d'accès renouvelées tous les 90 jours | `iam.access_keys_older_90d` eq `0` | Moyenne | iso27001: A.5.17<br>nist_csf: PR.AA-01 |

## web_application (9)

| ID | Contrôle | Critère de conformité | Gravité | Référentiels |
|---|---|---|---|---|
| WEB-001 | Application servie en HTTPS | `https` is_true | Critique | iso27001: A.8.24<br>nist_csf: PR.DS-02<br>law_09_08: Art. 23<br>hipaa: 164.312(e)(1) |
| WEB-002 | Redirection HTTP vers HTTPS | `http_redirects_to_https` is_true | Élevée | iso27001: A.8.24<br>nist_csf: PR.DS-02 |
| WEB-003 | Version TLS 1.2 ou supérieure | `tls.version` in `['TLSv1.2', 'TLSv1.3']` | Élevée | iso27001: A.8.24<br>nist_csf: PR.DS-02<br>hipaa: 164.312(e)(2)(ii) |
| WEB-004 | Certificat valide plus de 15 jours | `tls.certificate_days_remaining` gte `15` | Moyenne | iso27001: A.8.24<br>nist_csf: PR.DS-02 |
| WEB-005 | En-tête HSTS présent | `headers.strict_transport_security` is_true | Moyenne | iso27001: A.8.26<br>nist_csf: PR.DS-02 |
| WEB-006 | Politique de sécurité du contenu (CSP) | `headers.content_security_policy` is_true | Moyenne | iso27001: A.8.26<br>nist_csf: PR.PS-01 |
| WEB-007 | En-têtes anti-clickjacking et anti-sniffing | `headers.x_content_type_options` is_true **ET** `headers.x_frame_options` is_true | Faible | iso27001: A.8.26<br>nist_csf: PR.PS-01 |
| WEB-008 | Version du serveur non divulguée | `server_banner_disclosed` is_false | Faible | iso27001: A.8.9<br>nist_csf: PR.PS-01 |
| WEB-009 | Cookies avec attributs Secure et HttpOnly | `cookies.all_secure` is_true **ET** `cookies.all_httponly` is_true | Moyenne | iso27001: A.8.26<br>nist_csf: PR.DS-02 |

## Référentiels

| Clé | Nom | Usage |
|---|---|---|
| iso27001 | ISO/IEC 27001:2022 (Annexe A) | tous les actifs |
| iso27005 | ISO/IEC 27005:2022 | méthode de risque |
| nist_csf | NIST Cybersecurity Framework 2.0 | tous les actifs |
| law_09_08 | Loi marocaine 09-08 (protection des données personnelles) | actifs traitant : personal, health |
| law_05_20 | Loi marocaine 05-20 (cybersécurité) | tous les actifs |
| hipaa | HIPAA Security Rule (45 CFR 164) | actifs traitant : health |
