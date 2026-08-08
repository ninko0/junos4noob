# junos4noob — guide rapide (exemple FR)

> Ceci est un exemple de documentation en français, à destination des
> utilisateurs finaux (les développeurs qui utilisent l'outil). La
> documentation de référence du dépôt reste en anglais (voir
> `README.md`) — ce fichier est un échantillon, pas la doc principale à
> maintenir.

## À quoi ça sert

**junos4noob** est un petit outil web, autonome (pas de dépendance, pas
lié à un autre projet), qui permet de préparer une règle de pare-feu
Junos (SRX) sans connaître la syntaxe Junos. Vous n'avez pas besoin de
savoir ce qu'est une "zone de sécurité" ou un "address-book" : vous
choisissez d'où vient le trafic, où il va, et ce que c'est (quel
protocole/port), et l'outil écrit la commande à votre place.

**L'outil ne pousse jamais rien sur un équipement.** Il génère un bloc
de commandes `set` à copier, à faire relire par l'équipe réseau, puis à
charger manuellement (`configure private`, puis `commit check`).

## Avant de commencer

junos4noob a besoin de connaître les zones et objets déjà déclarés sur
votre pare-feu, pour vous les proposer dans les menus. Pour ça :

1. Utilisez l'outil **srxtool-go** (l'onglet "Analyze") pour analyser la
   configuration Junos concernée, puis téléchargez le fichier
   `inventory report.json`.
2. Ouvrez **junos4noob** dans votre navigateur, et importez ce fichier
   à l'étape 1 de la page. Le fichier est lu uniquement dans votre
   navigateur — il n'est jamais envoyé où que ce soit.

## Étapes du formulaire

1. **Nom de la règle** : un nom court, sans espace ni caractère
   spécial (lettres, chiffres, `_ . : / @ + -`), par exemple
   `ALLOW-DEV-TO-API`.
2. **Zone source** : la zone d'où part le trafic (celle où se trouve
   votre application/serveur).
3. **Objets source** : soit vous choisissez une IP/objet déjà connu
   dans cette zone (menu "— add an existing object —"), soit vous
   cliquez sur **+ New IP object…** pour en créer un nouveau (nom +
   adresse IP ou réseau, ex. `10.20.30.5` ou `10.20.30.0/24`). Vous
   pouvez aussi cocher **any** si la source ne doit pas être
   restreinte.
4. **Zone destination** et **objets destination** : même principe, côté
   destination.
5. **Protocole / port destination** : vous pouvez en ajouter **autant
   que nécessaire**, et les combiner librement —
   - choisissez une application existante dans le menu déroulant puis
     cliquez sur **Add** (répétez pour en ajouter plusieurs, par
     exemple HTTP *et* HTTPS sur la même règle),
   - et/ou cliquez sur **+ Define new application…** pour en définir
     une nouvelle (un ou plusieurs couples protocole/port, par exemple
     `tcp` / `8443`) — chaque application ajoutée apparaît comme une
     étiquette que vous pouvez retirer avec le ×,
   - cochez **any** si vous ne voulez aucune restriction de
     protocole/port (dans ce cas, les applications déjà ajoutées sont
     ignorées).
6. **Action** : `permit` (autoriser) ou `deny` (bloquer). Le choix
   `reject` n'est volontairement pas proposé ici : c'est une décision
   réseau (`reject` prévient l'appelant, `deny` reste silencieux) qui
   revient à l'équipe qui gère le pare-feu, pas à cet assistant.
7. Cliquez sur **Generate the commands**.

## Résultat

L'outil affiche un bloc de commandes prêt à copier, avec :

- la création des nouveaux objets IP (si vous en avez ajouté),
- la création de la nouvelle application (si vous en avez défini une),
- la règle elle-même (`set security policies ...`),
- un bouton pour télécharger le fichier (`rule.set`),
- le bloc de **rollback** (annulation exacte), également
  téléchargeable, à garder de côté au cas où la règle devrait être
  retirée.

**Ce bloc n'est pas appliqué automatiquement.** Transmettez-le à
l'équipe réseau (ou chargez-le vous-même si vous en avez les droits) —
c'est un brouillon de règle pré-rédigé, pas une validation de sécurité.

## Limites à connaître

- Si la configuration réelle a changé depuis l'export de l'inventaire
  que vous avez importé, ré-exportez-le via srxtool-go avant de générer
  une nouvelle règle : junos4noob ne travaille que sur ce qui a été
  importé.
- L'outil ne vérifie pas si une règle plus large existe déjà et
  autorise déjà ce trafic (pas de détection de recouvrement entre
  règles) — cette vérification reste à la charge du relecteur.
- Aucune authentification : à utiliser en local ou sur un réseau de
  confiance, pas exposé sur Internet.
