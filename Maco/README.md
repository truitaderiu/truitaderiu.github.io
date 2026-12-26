# Arbre de Nadal en ASCII — Regal Interactiu Privat

Una petita web 100% en art ASCII feta per regalar: primer has d'anar empenyent una bola de neu ben blanca cap a una caseta d'hivern, tombes l'entrada i entres dins per descobrir un arbre de Nadal orgànic (amb branques visibles!) al costat de la llar de foc, amb boles vermelles clicables i l'estrella al cim. Cada bola i l'estrella guarden un text maco i/o una foto (amb botó per veure-la també en **ASCII a color**!).

## Com funciona la privadesa?

Tot el text i les fotos es xifren **al teu propi navegador** amb **AES-256-GCM** (Web Crypto API) abans de guardar-se a `vault.enc.json`.

- **GitHub Pages només veu brossa xifrada**: ni els textos ni les fotos en clar pugen mai al repositori.
- **Mode `link` (recomanat)**: la clau secreta aleatòria de 256 bits va després del `#` (`.../#k=CLAU_SECRETA`). Els navegadors **no envien mai** la part del fragment `#...` al servidor.
- **Mode `passphrase`**: es protegeix amb una frase secreta que només sabeu vosaltres dos (PBKDF2-HMAC-SHA256, 600.000 iteracions) i una pista opcional.
- **Mode `both`**: cal tant l'enllaç privat amb `#k=...` com la frase secreta.

> Recordatori: no facis `git add` de fotos soltes ni d'`editor.html` si vols que el repositori sigui el mínim possible. El fitxer `.gitignore` ja bloqueja les fotos personals.

## Com personalitzar-ho

1. Obre [editor.html](editor.html) al navegador (recomanat servir la carpeta amb un servidor local senzill com `python3 -m http.server 8000` si vols fer servir el botó d'exportar un sol HTML, tot i que per descarregar `vault.enc.json` funciona directament).
2. Edita el títol de la dedicatòria, el missatge de l'**estrella** i les **boles** (textos i fotos; les fotos es redimensionen i comprimeixen automàticament al navegador).
3. Tria el mode de privadesa (`Enllaç secret`, `Frase secreta` o `Tots dos`) i prem **Previsualitza ara** per provar-ho.
4. Prem **Descarrega `vault.enc.json`** i guarda'l dins aquesta carpeta.
   - Si tries `Enllaç secret` o `Tots dos`, **guarda bé l'enllaç privat `#k=...`** que mostra l'editor (és la clau per obrir el regal i per tornar-lo a editar més endavant!).

## Publicar-ho gratis a GitHub Pages (3 passos)

1. Crea un repositori públic (o privat si tens GitHub Pro) a GitHub i puja **només** aquests 3 fitxers:
   - `index.html`
   - `crypto.js`
   - `vault.enc.json`
2. A **Settings → Pages**, tria *Deploy from a branch*, branca `main` i carpeta `/ (root)`, i desa.
3. Quan estigui publicat, envia-li l'enllaç privat (o fes un codi QR d'aquest enllaç en una targeteta escrita a mà!):
   - Mode `link`: `https://EL-TEU-USUARI.github.io/NOM-REPO/#k=LA-TEVA-CLAU`
   - Mode `passphrase`: `https://EL-TEU-USUARI.github.io/NOM-REPO/` (i li dones la pista o la frase)

## Fitxers del projecte

- `index.html` — L'experiència interactiva (pantalla de bloqueig ASCII, bola de neu, implosió, arbre 3D giratori i targetes de records).
- `editor.html` — Estudi local per crear, editar, previsualitzar i xifrar els records i fotos.
- `crypto.js` — Mòdul AES-256-GCM / PBKDF2 sense dependències externes.
- `vault.enc.json` — *(el crees tu des de `editor.html`)* Dades xifrades que es pengen al costat d'`index.html`.
