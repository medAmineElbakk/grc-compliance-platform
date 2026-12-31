"""Textes en langage simple pour le dashboard.

Chaque règle du catalogue technique est traduite pour un lecteur non spécialiste :
le problème, ce qui peut arriver, ce qui a été trouvé et ce qui est attendu.
Une règle absente de ce fichier reste affichée avec les textes du catalogue.
"""

from __future__ import annotations

from typing import Any, Callable, NamedTuple


class Texte(NamedTuple):
    probleme: str
    danger: str
    attendu: str
    trouve: str | Callable[[Any], str]  # texte fixe, modèle avec {v}, ou fonction


SOURCES = {
    "active_directory": "Active Directory", "firewall": "pare-feu", "linux_servers": "serveurs Linux",
    "windows_servers": "serveurs Windows", "database": "base de données",
}
AUDIT = {
    "logon_events": "les connexions", "account_management": "la gestion des comptes",
    "privilege_use": "l'usage des droits d'administrateur",
}
PROFILS = {"domain": "Domaine", "private": "Privé", "public": "Public"}


def _faux(noms: dict[str, str], debut: str) -> Callable[[Any], str]:
    def texte(valeur: Any) -> str:
        manquants = [noms.get(k, k) for k, ok in valeur.items() if ok is False]
        return debut + ", ".join(manquants)
    return texte


def _regles(valeur: Any) -> str:
    return " ; ".join(
        f"Règle {r.get('id', '?')} « {r.get('description') or 'sans description'} », port {r.get('port', 'inconnu')}"
        for r in valeur)


def _nombre(singulier: str, pluriel: str) -> Callable[[Any], str]:
    return lambda v: f"{v} {singulier if v in (0, 1) else pluriel}"


TEXTES: dict[str, Texte] = {
    # --- Active Directory
    "IAM-001": Texte("Les mots de passe sont trop courts",
                     "Un mot de passe court se devine rapidement avec un programme qui essaie toutes les combinaisons.",
                     "12 caractères au minimum", "{v} caractères suffisent"),
    "IAM-002": Texte("Les mots de passe trop simples sont acceptés",
                     "Des mots de passe comme « azerty » sont les premiers essayés par un attaquant.",
                     "Mélange de lettres, chiffres et symboles exigé", "Aucune exigence"),
    "IAM-003": Texte("Les comptes ne se bloquent pas après plusieurs erreurs",
                     "Un attaquant peut essayer autant de mots de passe qu'il veut.",
                     "Blocage après 1 à 10 erreurs",
                     lambda v: "Blocage désactivé" if v == 0 else f"Blocage après {v} erreurs"),
    "IAM-004": Texte("Trop de personnes sont administrateurs du domaine",
                     "Chaque compte administrateur volé donne accès à tout le réseau.",
                     "5 administrateurs au maximum", "{v} administrateurs"),
    "IAM-005": Texte("Des comptes oubliés sont encore actifs",
                     "Personne ne remarque qu'un compte oublié est utilisé par un attaquant.",
                     "Aucun compte inutilisé depuis 90 jours",
                     _nombre("compte inutilisé", "comptes inutilisés")),
    "IAM-006": Texte("Des administrateurs se connectent sans double authentification",
                     "Avec le seul mot de passe volé, un attaquant prend le contrôle du réseau.",
                     "Double authentification pour tous les administrateurs",
                     _nombre("administrateur sans double authentification",
                             "administrateurs sans double authentification")),
    "IAM-007": Texte("Le mot de passe du compte krbtgt est trop ancien",
                     "Ce compte signe toutes les connexions. S'il est volé, un attaquant peut se faire passer pour n'importe qui.",
                     "Changé depuis moins de 180 jours", "Changé il y a {v} jours"),
    "IAM-008": Texte("Le compte Invité est ouvert",
                     "N'importe qui peut entrer sur le réseau sans être identifié.",
                     "Compte Invité désactivé", "Compte Invité actif"),
    "IAM-009": Texte("Des mots de passe n'expirent jamais",
                     "Un mot de passe volé reste utilisable sans limite de temps.",
                     "Aucun mot de passe sans expiration", _nombre("compte concerné", "comptes concernés")),
    # --- Pare-feu
    "NET-001": Texte("Le pare-feu laisse entrer le trafic par défaut",
                     "Tout service oublié devient accessible depuis Internet.",
                     "Tout est bloqué sauf ce qui est autorisé", "Politique par défaut : {v}"),
    "NET-002": Texte("Une règle du pare-feu autorise tout",
                     "Cette règle annule la protection du pare-feu.",
                     "Aucune règle qui autorise tout le monde vers tout", _regles),
    "NET-003": Texte("Un accès à distance est ouvert à tout Internet",
                     "Les attaquants cherchent en permanence ces accès pour entrer dans le réseau.",
                     "Accès FTP, Telnet, SMB et RDP fermés à Internet", _regles),
    "NET-004": Texte("Le pare-feu peut être administré depuis Internet",
                     "Un attaquant peut essayer de prendre le contrôle du pare-feu.",
                     "Administration depuis le réseau interne seulement", "Administration ouverte sur Internet"),
    "NET-005": Texte("L'administration du pare-feu n'est pas chiffrée",
                     "Le mot de passe de l'administrateur peut être lu sur le réseau.",
                     "Connexion chiffrée (HTTPS) uniquement", "Connexion non chiffrée acceptée"),
    "NET-006": Texte("Les journaux du pare-feu ne sont pas sauvegardés ailleurs",
                     "Un attaquant peut effacer ses traces sur l'équipement.",
                     "Journaux envoyés vers un autre serveur", "Journaux gardés sur place"),
    "NET-007": Texte("Le pare-feu n'est pas à jour",
                     "Les failles déjà connues et corrigées restent exploitables.",
                     "Dernière version installée", "Une mise à jour est disponible"),
    # --- SIEM
    "LOG-001": Texte("Les journaux ne sont pas gardés assez longtemps",
                     "Après une attaque découverte tard, il est impossible de comprendre ce qui s'est passé.",
                     "365 jours au minimum", "{v} jours"),
    "LOG-002": Texte("Les alertes de sécurité sont désactivées",
                     "Une attaque en cours peut passer inaperçue.",
                     "Alertes activées", "Alertes désactivées"),
    "LOG-003": Texte("Un équipement important n'est pas surveillé",
                     "Une attaque sur cet équipement ne déclenche aucune alerte.",
                     "Tous les équipements importants envoient leurs journaux",
                     _faux(SOURCES, "Non surveillé : ")),
    "LOG-004": Texte("Des agents de surveillance sont déconnectés",
                     "Les machines concernées ne sont plus surveillées.",
                     "Aucun agent déconnecté", _nombre("agent déconnecté", "agents déconnectés")),
    "LOG-005": Texte("Les règles de détection sont anciennes",
                     "Les attaques récentes ne sont pas reconnues.",
                     "Mises à jour depuis moins de 30 jours", "Mises à jour il y a {v} jours"),
    # --- Linux
    "SYS-L01": Texte("Le compte root peut se connecter à distance",
                     "Un attaquant vise directement le compte qui a tous les droits.",
                     "Connexion directe de root interdite", "Réglage actuel : {v}"),
    "SYS-L02": Texte("La connexion à distance accepte un simple mot de passe",
                     "Un programme peut essayer des milliers de mots de passe.",
                     "Connexion par clé uniquement", "Mot de passe accepté"),
    "SYS-L03": Texte("Des mises à jour de sécurité sont en attente",
                     "Les failles déjà connues et corrigées restent exploitables.",
                     "Aucune mise à jour en attente", _nombre("mise à jour en attente", "mises à jour en attente")),
    "SYS-L04": Texte("Le système n'est plus maintenu par son éditeur",
                     "Les nouvelles failles ne seront jamais corrigées.",
                     "Version encore maintenue", "Version en fin de vie"),
    "SYS-L05": Texte("Le pare-feu du serveur est désactivé",
                     "Tous les services du serveur sont accessibles sur le réseau.",
                     "Pare-feu actif", "Pare-feu désactivé"),
    "SYS-L06": Texte("Les actions sensibles ne sont pas enregistrées",
                     "En cas d'attaque, on ne sait pas qui a fait quoi.",
                     "Enregistrement (auditd) actif", "Enregistrement désactivé"),
    "SYS-L07": Texte("L'heure du serveur n'est pas synchronisée",
                     "Les journaux de plusieurs machines ne peuvent pas être comparés.",
                     "Synchronisation active", "Synchronisation désactivée"),
    "SYS-L08": Texte("Plusieurs comptes ont tous les droits",
                     "Un compte caché peut servir de porte d'entrée permanente.",
                     "Un seul compte root", lambda v: "Comptes : " + ", ".join(map(str, v))),
    "SYS-L09": Texte("Des comptes n'ont pas de mot de passe",
                     "N'importe qui peut se connecter avec ces comptes.",
                     "Aucun compte sans mot de passe", _nombre("compte concerné", "comptes concernés")),
    "SYS-L10": Texte("Le disque n'est pas chiffré",
                     "Si le disque est volé, les données personnelles sont lisibles.",
                     "Disque chiffré", "Disque non chiffré"),
    # --- Windows
    "SYS-W01": Texte("Des mises à jour critiques manquent",
                     "Les failles déjà connues et corrigées restent exploitables.",
                     "Aucune mise à jour critique manquante",
                     _nombre("mise à jour manquante", "mises à jour manquantes")),
    "SYS-W02": Texte("Le pare-feu Windows est désactivé",
                     "Les services du serveur sont accessibles sur le réseau.",
                     "Pare-feu actif sur tous les profils", _faux(PROFILS, "Désactivé sur : ")),
    "SYS-W03": Texte("L'antivirus ne protège pas en temps réel",
                     "Un logiciel malveillant peut s'exécuter sans être bloqué.",
                     "Protection en temps réel active", "Protection désactivée"),
    "SYS-W04": Texte("L'antivirus n'est pas à jour",
                     "Les virus récents ne sont pas reconnus.",
                     "Mis à jour depuis moins de 7 jours", "Mis à jour il y a {v} jours"),
    "SYS-W05": Texte("Un ancien protocole dangereux est actif (SMBv1)",
                     "Le virus WannaCry s'est propagé grâce à ce protocole.",
                     "SMBv1 désactivé", "SMBv1 actif"),
    "SYS-W06": Texte("Le bureau à distance est mal protégé",
                     "Un attaquant atteint l'écran de connexion sans s'être identifié.",
                     "Identification exigée avant la connexion", "Identification préalable non exigée"),
    "SYS-W07": Texte("Certaines actions ne sont pas enregistrées",
                     "En cas d'attaque, une partie des actions reste invisible.",
                     "Toutes les actions sensibles enregistrées", _faux(AUDIT, "Non enregistré : ")),
    "SYS-W08": Texte("Le disque n'est pas chiffré",
                     "Si le disque est volé, les données personnelles sont lisibles.",
                     "Disque chiffré (BitLocker)", "Disque non chiffré"),
    "SYS-W09": Texte("Windows n'est plus maintenu par Microsoft",
                     "Les nouvelles failles ne seront jamais corrigées.",
                     "Version encore maintenue", "Version en fin de vie"),
    # --- Bases de données
    "DB-001": Texte("Les connexions à la base ne sont pas chiffrées",
                    "Les données peuvent être lues pendant leur transfert.",
                    "Connexion chiffrée obligatoire", "Connexion non chiffrée acceptée"),
    "DB-002": Texte("Les données de la base ne sont pas chiffrées",
                    "Si le disque est volé, les données personnelles sont lisibles.",
                    "Données chiffrées", "Données non chiffrées"),
    "DB-003": Texte("La base accepte des connexions sans mot de passe",
                    "N'importe qui sur le réseau peut lire les données.",
                    "Mot de passe toujours exigé", _nombre("accès sans mot de passe", "accès sans mot de passe")),
    "DB-004": Texte("La vérification des mots de passe est dépassée",
                    "Un mot de passe intercepté est plus facile à retrouver.",
                    "Méthode récente (scram-sha-256)", "Méthode actuelle : {v}"),
    "DB-005": Texte("La base est accessible depuis Internet",
                    "Un attaquant peut l'atteindre directement.",
                    "Accès limité aux applications", "Accès public ouvert"),
    "DB-006": Texte("La dernière sauvegarde est trop ancienne",
                    "En cas de panne ou d'attaque, les données récentes sont perdues.",
                    "Moins de 24 heures", "Il y a {v} heures"),
    "DB-007": Texte("La restauration des sauvegardes n'a pas été testée récemment",
                    "Une sauvegarde jamais testée peut être inutilisable le jour où on en a besoin.",
                    "Test depuis moins de 180 jours", "Dernier test il y a {v} jours"),
    "DB-008": Texte("Les accès à la base ne sont pas enregistrés",
                    "On ne peut pas savoir qui a consulté les données.",
                    "Enregistrement des accès actif", "Enregistrement désactivé"),
    "DB-009": Texte("Le logiciel de base de données n'est plus maintenu",
                    "Les nouvelles failles ne seront jamais corrigées.",
                    "Version encore maintenue", "Version en fin de vie"),
    # --- Cloud
    "CLD-001": Texte("Le compte principal du cloud n'a pas de double authentification",
                     "Avec le seul mot de passe volé, un attaquant contrôle tout le cloud.",
                     "Double authentification active", "Double authentification absente"),
    "CLD-002": Texte("Le compte principal du cloud a des clés d'accès",
                     "Une clé volée donne tous les droits, sans mot de passe.",
                     "Aucune clé", _nombre("clé", "clés")),
    "CLD-003": Texte("Un utilisateur du cloud n'a pas de double authentification",
                     "Avec le seul mot de passe volé, un attaquant entre dans le cloud.",
                     "Double authentification pour tous",
                     _nombre("utilisateur concerné", "utilisateurs concernés")),
    "CLD-004": Texte("Un espace de stockage est public",
                     "N'importe qui sur Internet peut lire les fichiers.",
                     "Aucun espace public", _nombre("espace public", "espaces publics")),
    "CLD-005": Texte("Un espace de stockage n'est pas chiffré",
                     "Les fichiers sont lisibles par toute personne qui y accède.",
                     "Tous les espaces chiffrés", _nombre("espace non chiffré", "espaces non chiffrés")),
    "CLD-006": Texte("Les actions dans le cloud ne sont pas enregistrées",
                     "En cas d'attaque, on ne sait pas qui a fait quoi.",
                     "Enregistrement actif", "Enregistrement désactivé"),
    "CLD-007": Texte("Des clés d'accès au cloud sont trop anciennes",
                     "Plus une clé est ancienne, plus elle risque d'avoir été copiée.",
                     "Clés changées tous les 90 jours", _nombre("clé trop ancienne", "clés trop anciennes")),
    # --- Applications web
    "WEB-001": Texte("Le site n'est pas chiffré",
                     "Les mots de passe et les données peuvent être lus pendant leur transfert.",
                     "Site en HTTPS", "HTTPS absent ou certificat refusé"),
    "WEB-002": Texte("La version non chiffrée du site reste accessible",
                     "Un visiteur peut envoyer ses données sans protection.",
                     "Redirection automatique vers HTTPS", "Pas de redirection"),
    "WEB-003": Texte("Le chiffrement du site est dépassé",
                     "Les anciennes versions ont des failles connues.",
                     "TLS 1.2 ou 1.3", "Version {v}"),
    "WEB-004": Texte("Le certificat du site expire bientôt",
                     "Les visiteurs verront une alerte et le site paraîtra dangereux.",
                     "Valable encore 15 jours au moins", "{v} jours restants"),
    "WEB-005": Texte("Le navigateur n'est pas obligé d'utiliser HTTPS",
                     "Un attaquant peut ramener le visiteur vers la version non chiffrée.",
                     "Protection HSTS présente", "Protection absente"),
    "WEB-006": Texte("Le site ne limite pas les scripts autorisés",
                     "Un script malveillant ajouté dans une page peut voler des données.",
                     "Protection CSP présente", "Protection absente"),
    "WEB-007": Texte("Le site peut être affiché dans une page piégée",
                     "Un visiteur peut cliquer sur un bouton caché sans le savoir.",
                     "Deux protections présentes", "Au moins une protection absente"),
    "WEB-008": Texte("Le site affiche la version de son serveur",
                     "Un attaquant sait tout de suite quelles failles essayer.",
                     "Version masquée", "Version visible"),
    "WEB-009": Texte("Les cookies de connexion sont mal protégés",
                     "Un script malveillant peut voler la session d'un utilisateur.",
                     "Cookies chiffrés et invisibles pour les scripts", "Au moins une protection absente"),
}


def probleme(resultat: dict) -> str:
    texte = TEXTES.get(resultat["control_id"])
    return texte.probleme if texte else f"À corriger : {resultat['control_title']}"


def trouve(resultat: dict) -> str:
    """Décrit la valeur constatée ; repli sur le message technique du moteur."""
    texte = TEXTES.get(resultat["control_id"])
    valeurs = list(((resultat.get("evidence") or {}).get("observed") or {}).values())
    if not texte or not valeurs:
        return resultat["message"]
    try:
        return texte.trouve(valeurs[0]) if callable(texte.trouve) else texte.trouve.format(v=valeurs[0])
    except (AttributeError, TypeError, KeyError, ValueError):
        return resultat["message"]
