# Saját tulajdonú home beépített SFTP-hez

Vizsgálat és módosítás: 2026-11-09. Forráságak: `sftp-chroot`,
`internal-sftp`. Ez a feljegyzés a mostani módosításra vonatkozik; a korábbi
`SECURITY-REVIEW.hu.md` az eredeti patchfájlok állapotát írja le.

## A vizsgált jogosultsági határ

Az eredeti chroot-kódban sikeres `chroot()` után még ezek következtek:

1. `chdir("/")`, majd `dropbear_log()`, amely syslogot, illetve stderr-módban
   `localtime()`-ot és formázott kiírást használhat.
2. A home string felszabadítása és az új `/` string foglalása.
3. `DROPBEAR_SVR_DROP_PRIVS=1` esetén `svr_switch_user()`: `setgid()`, majd
   `getgrnam("utmp")`, esetleg a mentett utmp GID beállítása, végül `setuid()`.
4. `DROPBEAR_SVR_DROP_PRIVS=0` esetén a kapcsolatfolyamat egyáltalán nem adta
   le itt a root jogosultságot; csak a későbbi session-gyermek váltott userre.

Ezért nem volt elegendő egyszerűen eltávolítani a home tulajdonosának
ellenőrzését. A rootként, már a felhasználó által írható fájlrendszerben
végzett libc/NSS-műveleteket és a későbbi root kapcsolatfolyamatot is ki
kellett zárni. A megvizsgált hibából nem állítottunk elő rootjog-szerző
exploitot.

## Az új sorrend

A csoporttagság megállapítása, a home ellenőrzése, az `initgroups()`,
`setgid()` és `tzset()` még a gazdarendszer fájlrendszerében fut.
A home bejárása abszolút útvonalon, `openat()` és `O_NOFOLLOW` használatával
történik. Az ellenőrzés és a belépés ugyanarra a megnyitott könyvtárra
vonatkozik; nincs második feloldás az eredeti útvonal alapján.

A kritikus sorrend:

```
fchdir(ellenőrzött_home_fd)
close(ellenőrzött_home_fd)
chroot(".")
setuid(felhasználó_uid)
getuid/geteuid/getgid/getegid ellenőrzés
```

Sikeres chroot után a UID-váltásig nincs naplózás, NSS-lekérdezés,
memóriafoglalás vagy normál cleanup. A jogosultságváltás hibája közvetlen
`_exit()`-hez vezet. A chroot hibája még a gazdarendszer gyökerével kezelt,
naplózható hiba.

A műveletek root effektív UID mellett indulnak; a cél UID nem lehet 0.
A root által végzett `setgid()` és `setuid()` a valós, effektív és mentett
azonosítókat is átállítja a szokásos Linux jogosultsági környezetben.
Forrás: [setgid(2)](https://man7.org/linux/man-pages/man2/setgid.2.html),
[setuid(2)](https://man7.org/linux/man-pages/man2/setuid.2.html).

Ez a jogosultságleadás `DROPBEAR_SVR_DROP_PRIVS=0` esetén is a kapcsolatot
kezelő folyamatban történik. A későbbi `svr_switch_user()` már csak a
felhasználóazonosságot ellenőrzi: nem jut el az utmp NSS-lekérdezéshez, és nem
őriz utmp mentett csoportjogot. PTY ezeknek a felhasználóknak amúgy sem
engedett. A PAM-hitelesítés `send_msg_userauth_success()` utáni cleanupja,
ha PAM-ot használnak, szintén már a user jogaival fut.

A megvizsgált jelkezelők közül SIGINT/SIGTERM csak flaget állít, SIGSEGV
közvetlen kiírás után `_exit()`-tel zár; a SIGCHLD-kezelő a gyermekek
begyűjtésére szolgál. A sikeres auth/chroot ezen szakaszában még nincs
session-gyermek. A chrootolt folyamat nem kap új klienskérést a szinkron
jogosultságváltás közben.

## Mikor engedett a saját tulajdonú home?

Mindkét feltétel szükséges:

- `DROPBEAR_SFTP_INTERNAL=1`, a beépített szerver kódjával együtt fordítva;
- `DROPBEAR_SFTP_CHROOT_SERVER` pontosan `"internal-sftp"`.

A tulajdonos ekkor root vagy maga a belépő felhasználó lehet. Más felhasználó
tulajdona és a group/other írás továbbra sem engedett. Külső szervernél a
home-nak root tulajdonúnak kell maradnia. A szülőkönyvtárak mindkét esetben
root tulajdonúak és group/other által nem írhatók; symlink és `.`/`..`
útvonalkomponens nem megengedett.

Az internal ág ugyanazt a `SFTP_INTERNAL_NAME` konstansot használja az
indításhoz, mint az új ellenőrzés. A chroot patch a forced command feldolgozása
után állítja be a szerverparancsot; a beépített szerver a külső programindítás
előtt átveszi a vezérlést, és nem tér vissza. A shell, exec, PTY és forwarding
korlátozásai megmaradnak.

Példa megfelelő struktúrára:

```
/home          root:root  755
/home/alice    alice:...  700
```

A kliens `/` alatt közvetlenül írhat. Ez szándékos eltérés az OpenSSH
ChrootDirectory root-tulajdonosi szabályától.

## Ellenőrzések

- 56 regressziós eset, nyolc konfigurációban, ASan/UBSan mellett:
  internal be/ki, beépített/külső parancs, korai jogosultságleadás be/ki.
- Saját/root/más tulajdonos, írható home/szülő, symlinkelt home/szülő,
  relatív útvonal, dot komponensek, nem könyvtár, root account.
- `initgroups`, `setgid`, `fchdir`, `chroot`, `setuid` hibáinak injektálása;
  látszólag sikeres, de hibás UID/GID-váltás és közvetlen kilépés ellenőrzése.
- A validálás után lecserélt home mellett a korábban megnyitott könyvtár
  marad a cél. A könyvtárcsere és symlinkműveletek valódi fájlrendszeren futnak.
- A patchek külön-külön és együtt alkalmazhatók. A két alkalmazási sorrend
  azonos forrást eredményez.
- Teljes Dropbear-fordítás macOS-en: önálló chroot és chroot + internal SFTP.
  macOS-en nincs `setresgid`, ezért a teljes build `DROPBEAR_SVR_DROP_PRIVS=0`
  mellett futott; az 1-es változatot az instrumentált regresszió lefedi.
- A forrás lintje és a forrásmódosítások whitespace-ellenőrzése sikeres.
- Bekapcsolt internal SFTP hiányzó implementációval fordítási hibát ad;
  nem engedi tévesen a külső programra alkalmazni az enyhébb szabályt.

A teszt a chrootot és a credential-rendszerhívásokat instrumentálja; ezen a
macOS gépen valódi Linux/root SSH-integrációs teszt nem történt. Ez nem
igazolás minden platformra vagy libc/NSS/PAM-kombinációra. Éles Linux
bevezetés előtt az adott builddel és felhasználóval ellenőrizni kell a
belépést, feltöltést, a chroot határát és a tiltott SSH-kéréseket.

A mostani módosítás nem változtatja meg a chroot-csoport meghatározását:
a korábbi auditban jelzett sikertelen `getgrnam()` és a hiányos NSS `gr_mem`
lista problémája továbbra is fennáll. A helyi csoportnak léteznie kell;
SSSD/LDAP-csoportkezeléshez ez továbbra is külön javítást igényel.
