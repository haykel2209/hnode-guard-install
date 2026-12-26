# HNODE GUARD — fichiers d'installation (publics, aucun secret)

Relais, sur le serveur principal (une seule fois) :

    curl -fsSL https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main/installer_relais.sh | sudo bash

Mettre à jour le relais (garde le téléphone relié et les serveurs) :

    curl -fsSL https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main/maj_relais.sh | sudo bash

Ajouter un serveur (toujours la même ligne, puis scanner le QR dans l'appli) :

    curl -fsSL https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main/ajouter.sh | sudo bash
