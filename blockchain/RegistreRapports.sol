// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @title Registre des rapports d'audit partagé entre l'auditeur, le client et le RSSI.
/// @notice Un rapport déposé ne peut être ni modifié ni supprimé : aucune fonction ne le permet.
contract RegistreRapports {
    struct Rapport {
        bytes32 empreinte; // SHA-256 du contenu
        uint64 deposeLe;
        uint64 signeClient; // 0 tant que le client n'a pas signé
        uint64 signeRssi; // 0 tant que le RSSI n'a pas signé
        bytes contenu; // rapport complet, JSON compressé (gzip)
    }

    address public immutable auditeur;
    address public immutable client;
    address public immutable rssi;

    Rapport[] private rapports;
    mapping(bytes32 => uint256) public numeroDe; // empreinte -> numéro, 0 si inconnue

    event RapportDepose(uint256 indexed numero, bytes32 empreinte);
    event RapportSigne(uint256 indexed numero, address indexed signataire);

    error NonAutorise();
    error EmpreinteIncorrecte();
    error DejaDepose();
    error DejaSigne();
    error RapportInconnu();

    /// @dev Le compte qui déploie le contrat est l'auditeur.
    constructor(address client_, address rssi_) {
        require(client_ != address(0) && rssi_ != address(0) && client_ != rssi_
            && client_ != msg.sender && rssi_ != msg.sender, "trois parties distinctes");
        auditeur = msg.sender;
        client = client_;
        rssi = rssi_;
    }

    /// @notice L'auditeur dépose et signe un rapport. Le contrat recalcule l'empreinte.
    function deposer(bytes32 empreinte, bytes calldata donnees) external returns (uint256 numero) {
        if (msg.sender != auditeur) revert NonAutorise();
        if (sha256(donnees) != empreinte) revert EmpreinteIncorrecte();
        if (numeroDe[empreinte] != 0) revert DejaDepose();
        rapports.push(Rapport(empreinte, uint64(block.timestamp), 0, 0, donnees));
        numero = rapports.length;
        numeroDe[empreinte] = numero;
        emit RapportDepose(numero, empreinte);
    }

    /// @notice Le client ou le RSSI signe exactement le contenu qu'il a lu.
    function signer(uint256 numero, bytes32 empreinte) external {
        Rapport storage r = _rapport(numero);
        if (r.empreinte != empreinte) revert EmpreinteIncorrecte();
        if (msg.sender == client) {
            if (r.signeClient != 0) revert DejaSigne();
            r.signeClient = uint64(block.timestamp);
        } else if (msg.sender == rssi) {
            if (r.signeRssi != 0) revert DejaSigne();
            r.signeRssi = uint64(block.timestamp);
        } else {
            revert NonAutorise();
        }
        emit RapportSigne(numero, msg.sender);
    }

    function total() external view returns (uint256) {
        return rapports.length;
    }

    function etat(uint256 numero) external view
        returns (bytes32 empreinte, uint64 deposeLe, uint64 signeClient, uint64 signeRssi)
    {
        Rapport storage r = _rapport(numero);
        return (r.empreinte, r.deposeLe, r.signeClient, r.signeRssi);
    }

    function contenu(uint256 numero) external view returns (bytes memory) {
        return _rapport(numero).contenu;
    }

    function _rapport(uint256 numero) private view returns (Rapport storage) {
        if (numero == 0 || numero > rapports.length) revert RapportInconnu();
        return rapports[numero - 1];
    }
}
