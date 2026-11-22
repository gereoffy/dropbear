# dropbear TOTP (jelszó + 6 jegyű kód)

A jelszavas belépéshez a jelszó után közvetlenül be kell gépelni az
authenticator app 6 jegyű kódját. A `hunter2` jelszó és a `123456` kód esetén a
beírandó jelszó: `hunter2123456`. Nincs külön prompt, ezért bármelyik SSH
kliens használható (OpenSSH, PuTTY, telefonos appok).

Branch a forkban: `totp-auth` (https://github.com/gereoffy/dropbear), a patch
`0001-Add-TOTP-second-factor-for-password-logins.patch` a dropbear upstream
master-re (2026.94 utáni) készült, `git format-patch`-csel az ágból. Önállóan
felmegy, a chroot és az internal-sftp patchekhez nem nyúl.

## Bekapcsolás (`localoptions.h`)

```c
#define DROPBEAR_SVR_PASSWORD_AUTH 1      /* kell hozzá */
#define DROPBEAR_SVR_TOTP_AUTH 1
#define DROPBEAR_TOTP_FILE "/etc/dropbear/totp"   /* alapérték */
#define DROPBEAR_TOTP_REQUIRED 0          /* 0: csak a fájlban szereplőknek kötelező; 1 (alapérték): mindenkinek */
#define DROPBEAR_TOTP_WINDOW 1            /* +-30 mp; 4 = +-2 perc */
```

## Fokozatos bevezetés

Akinek van sora a fájlban, annak a jelszó mellé mindig kötelező a kód. A többiek
a `DROPBEAR_TOTP_REQUIRED` értékétől függnek:

- `0`: sima jelszóval lépnek be, ahogy eddig. Így egyesével lehet felvenni a
  usereket, senki sem lesz kitiltva. A kódot csak a fájlban szereplő usernél
  vágja le a jelszó végéről a dropbear, ezért a többieknél egy számjegyre
  végződő jelszó sem sérül.
- `1`: sorral nem rendelkező user jelszóval nem tud belépni (logban: `No TOTP
  secret`), publickey-vel igen. Ezt akkor kapcsold be, ha mindenki megkapta a
  titkát.

Az átállás lépései: 1) `REQUIRED 0`-val indul a szerver, 2) felveszed a
tesztelő 1-2 usert a fájlba, 3) amikor mindenki kapott titkot, `REQUIRED 1`
és dropbear újraindítás.

A fájl nélkül, rossz módú fájllal vagy hibás sorral minden jelszavas belépés
elutasított, a `REQUIRED 0` mellett is, hogy egy elrontott beállítás ne engedjen
be senkit kód nélkül. Az üres, 0600-s fájl rendben van: ilyenkor `REQUIRED 0`
mellett mindenki jelszóval lép be.
```

Kikapcsolt állapotban a patch kódja nem kerül a binárisba. PAM-mal nem
használható (a dropbear a PAM-ot és a jelszót sem engedi egyszerre).

## Felhasználó felvétele

A `droptotp` (Python 3, csak standard könyvtár, saját QR kódoló) egy lépésben
létrehozza a titkot, beírja a fájlba és QR kódként kirajzolja:

```bash
droptotp arpi          # új titok, QR kód, bejegyzés a /etc/dropbear/totp-ba
droptotp -r arpi       # meglévő titok cseréje
droptotp -d arpi       # a user titkának törlése
droptotp -a arpi       # sima ASCII QR (világos hátterű terminálhoz)
```

Root-ként (vagy annak a usernek a nevében) kell futtatni, aki a dropbeart
futtatja. A többi kapcsoló (`-f FILE`, `-i ISSUER`, `-l LABEL`) a `droptotp -h`-ban
van. A fájlt ugyanazzal a zárral írja, amit a dropbear használ, és a rossz
tulajdonosú vagy módú fájlt nem javítja ki csendben, hanem hibát ad.

Kézzel ugyanez:

```bash
install -d -m 700 /etc/dropbear
touch /etc/dropbear/totp && chmod 600 /etc/dropbear/totp
SECRET=$(head -c 20 /dev/urandom | base32)
echo "alice:$SECRET:0000000000" >> /etc/dropbear/totp
echo "otpauth://totp/dropbear:alice@szerver?secret=$SECRET&issuer=dropbear"
```

Az `otpauth://` címet QR-ként (`qrencode -t ansiutf8 'otpauth://...'`) vagy a
`SECRET` begépelésével lehet az appba (Google Authenticator, Aegis, FreeOTP,
1Password stb.) felvenni. A beállítások: SHA1, 6 jegy, 30 mp, ezek az alapok.

A fájl formátuma soronként `user:BASE32TITOK:0000000000`, a `#` kezdetű és az
üres sorok kimaradnak. Az utolsó mező pontosan 10 számjegy, ez az utoljára
elfogadott időlépés. A dropbear minden sikeres belépés után helyben felülírja,
ezért ugyanaz a kód csak egyszer használható, a lehallgatott vagy keyloggerrel
megszerzett kód utólag nem játszható vissza.

A fájl tulajdonosa az a felhasználó legyen, akinek a nevében a dropbear fut
(általában root), módja 0600, különben a dropbear elutasítja és a logba írja.

## Viselkedés

- A jelszó és a kód ellenőrzése mindig lefut, a hibaüzenet kívülről nem árulja
  el, melyik volt rossz. A logban `Bad password attempt` illetve `Bad TOTP code`
  látszik.
- Rossz jelszóval egy jó kód nem használódik el.
- A publickey belépést a TOTP nem érinti, ezért a saját gépekről maradhat a
  kulcs, az idegen gépekről a jelszó+kód. A sorral nem rendelkező userekre a
  `DROPBEAR_TOTP_REQUIRED` vonatkozik (lásd fent).
- Az új kód lépése a legutóbb elfogadottnál nagyobb kell legyen. Ablak=1 esetén
  két belépés között ezért legfeljebb ~30-60 mp-et kell várni.
- `-B` (üres jelszó engedélyezése) nem használható a TOTP-vel, a dropbear
  indulásakor hibával kilép.
- A jelszó + kód együtt legfeljebb 100 karakter (`DROPBEAR_MAX_PASSWORD_LEN`).
- A 6 jegyű kód brute-force ellen önmagában gyenge, ezért érdemes
  `MAX_AUTH_TRIES`, `MAX_UNAUTH_PER_IP` és fail2ban jellegű védelem.

## Mit véd és mit nem

Véd az ellopott, kilesett vagy újrahasznált jelszó, a keylogger utólagos
használata és a lehallgatott/logolt jelszó ellen. Nem véd az ellen, ha a
keylogger a kód érvényességi idején belül (30 mp + az ablak) azonnal be tud lépni,
és az idegen gépen futó session tartalmát sem védi. Idegen gépen ellenőrizd a
host key ujjlenyomatát.

## Tesztelés

Az RFC 6238 vektorokkal ellenőrzött független Python generátorral, OpenSSH
klienssel és helyben futtatott dropbear szerverrel `REQUIRED 1` mellett 13
eset, `REQUIRED 0` mellett további 12 ment végig (a sorral nem rendelkező user
sima jelszóval, számjegyre végződő jelszóval, üres fájl, és a hibás beállítások
elutasítása). A 13 eset: jó belépés,
ugyanaz a kód másodszor, következő lépés kódja, régebbi kód, rossz jelszó (az
állapot nem változik), rossz kód, kód nélkül, ablakon kívüli kód, nem szereplő
user, rossz fájlmód, hibás állapotmező, kisbetűs titok CRLF sorvéggel. Mind az
elvárt eredményt adta. A dropbear lintje (`src/dropbear_lint.sh`) tiszta, és a
kikapcsolt opcióval a binárisba nem kerül be a TOTP kód.
