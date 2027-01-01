# Panel bezpieczeństwa

Graficzny panel dla Linuksa do obsługi ClamAV oraz podglądu stanu ochrony, zapory i aktualizacji. Umożliwia skanowanie plików, przeglądanie raportów i zarządzanie ochroną w tle. Dodatkowa weryfikacja dzienników AI jest domyślnie wyłączona.

## Szybki start

Rozpakuj projekt, przejdź do jego katalogu i uruchom jako zwykły użytkownik:

```bash
./zainstaluj.sh check
./zainstaluj.sh install
```

Instalator może poprosić o zgodę na doinstalowanie brakujących pakietów. Po instalacji uruchom `clamav-panel` z menu aplikacji lub z `~/.local/bin/clamav-panel`. Szczegóły zależności, odinstalowania i konfiguracji znajdziesz poniżej.

Panel bezpieczeństwa dla Linuksa pokazuje stan ochrony w oknie i w zasobniku. W widoku „Przegląd” znajdziesz też ostatni ukończony skan i skrót do historii. W wąskim oknie menu zwija się do ikon. Po najechaniu na ikonę zobaczysz nazwę modułu.

- **Trwa sprawdzanie** oznacza, że panel czeka na wyniki kontroli lub pierwszy raport monitora.
- **Niepełne dane o bezpieczeństwie** pojawiają się, gdy brakuje informacji, np. z dziennika SSH albo z kontroli aktualizacji.
- **Wymaga uwagi** oznacza wykryty problem i ma pierwszeństwo przed pozostałymi stanami.
- **Wszystko w porządku** oznacza, że kontrole zwróciły wyniki i panel nie widzi problemu z ochroną. Dostępne aktualizacje i liczba prób logowania są pokazywane oddzielnie.

Kliknięcie wiersza lub ikony otwiera stronę modułu. Przycisk X chowa okno do zasobnika, jeśli jest dostępny.
Gdy pojawi się nowy problem (ClamAV, zapora, OpenSnitch, SELinux lub AppArmor, miejsce na dysku), zasobnik pokazuje powiadomienie; kliknięcie otwiera panel. Ten sam problem nie powtarza się co 5 s, wróci dopiero po naprawie i nowej awarii. Wykrycia wirusów zgłasza osobno usługa `clamav-notify`.

## Kafelki
- **Ochrona przed wirusami** (ClamAV): stan ochrony, skany (szybki/pełny/przyrostowy, wielowątkowy przez clamd),
kwarantanna, wykrycia, wykluczenia skanów ręcznych z kopiami zapasowymi i rollbackiem, przywracanie z kwarantanny na dawne miejsce. Zmiany konfiguracji przez pkexec (hasło).
- **Zapora i sieć**, trzy zakładki:
  - *Przychodzące (firewalld)*: usługi i porty domyślnej strefy; dodawanie i usuwanie przez pkexec, od razu i na stałe (`--permanent`).
  - *Wychodzące (OpenSnitch)*: lista reguł, włączanie/wyłączanie i usuwanie reguły oraz całej usługi `opensnitch`. Pliki reguł są 0600 dla roota,
    więc „Wczytaj reguły” i każda zmiana pytają o hasło (jedno na akcję). Daemon sam wczytuje zmiany. Okienka „pozwolić na połączenie?” zostają w `opensnitch-ui`.
  - *Nasłuchujące porty*: TCP bez adresów lokalnych, z nazwą programu (`ss -tlnp`; cudze procesy bez nazwy).
  Kafelek jest czerwony, gdy firewalld albo OpenSnitch nie działa.
- **Aktualizacje**. Co 30 minut panel sprawdza pakiety przy użyciu menedżera dystrybucji. Podaje polecenie do samodzielnej aktualizacji. Nie instaluje pakietów w tle.
- **SELinux lub AppArmor**. Panel sprawdza tryb SELinux lub stan modułu jądra AppArmor. Aktywny moduł AppArmor nie oznacza, że każdy proces ma wymuszony profil. Profile sprawdzisz przez `sudo aa-status`.
- **Dysk**: zajętość systemów plików (`df`); czerwony od 90%. Przycisk „Sprawdź stan dysków SMART” pyta o hasło (`smartctl`).
- **Logowania SSH**: nieudane próby z ostatnich 7 dni z dziennika usługi `ssh` lub `sshd` (wymaga dostępu do dziennika systemowego).

Kolejny kafelek to `add_tile(...)` w `Panel.__init__` plus odświeżanie jego tekstu w `refresh_summary`.

## Pakiety systemowe

W wydaniu dostępne są pakiety DEB dla Debian/Ubuntu oraz RPM zbudowany dla Fedory 45. Pakiety instalują panel w `/usr` i udostępniają go w menu aplikacji. Zależności i dostępność pakietów zależą od dystrybucji. Przed instalacją sprawdź sumy SHA-256 wydania.

```bash
sudo apt install ./clamav-panel_0.1.1_all.deb
# Fedora 45
sudo dnf install ./clamav-panel-0.1.1-1.fc45.noarch.rpm
```

Zainstalowany pakiet usuwa się przez `sudo apt remove clamav-panel` lub `sudo dnf remove clamav-panel`. Dane użytkownika i ustawienia pozostają w katalogu domowym. Przed usunięciem zatrzymaj monitor i wyłącz jego autostart w panelu. Nie uruchamiaj instalatora plikowego dla tej samej instalacji systemowej.

Dla Arch Linux dostępny jest przepis `packaging/arch/PKGBUILD`. W rozpakowanym projekcie uruchom `makepkg -si` w katalogu `packaging/arch` jako zwykły użytkownik. Przepis buduje pakiet z lokalnych źródeł.

Skrypty i specyfikacja do budowania pakietów są w `packaging/`. Polecenie `bash packaging/build.sh KATALOG_WYNIKOWY` wymaga narzędzi dpkg-deb i rpmbuild.

## Instalacja

Sprawdź [wymagania](#wymagania). W katalogu projektu uruchom instalator jako zwykły użytkownik.

    ./zainstaluj.sh check      # sprawdzenie zależności bez instalacji
    ./zainstaluj.sh install-deps  # doinstaluj pakiety po potwierdzeniu, bez instalowania panelu
    ./zainstaluj.sh            # kopia do ~/.local/lib/clamav-panel/<wersja>, polecenie ~/.local/bin/clamav-panel i wpis menu
    ./zainstaluj.sh uninstall  # usuń program i jego autostart, zachowaj dane
    ./zainstaluj.sh status     # bieżąca i poprzednia wersja, sumy kontrolne
    ./zainstaluj.sh rollback   # powrót do poprzedniej wersji
    ./zainstaluj.sh autostart on|off   # opcjonalny autostart monitora /home (bez kwarantanny); domyślnie wyłączony

W **Ochrona przed wirusami → Ustawienia → Ochrona** zaznacz „Uruchamiaj cały panel w tle po zalogowaniu”. Od następnego logowania do pulpitu panel wystartuje bez okna (`--background`). Otworzysz go z zasobnika lub menu aplikacji. Opcja jest domyślnie wyłączona i działa niezależnie od autostartu monitora.

W **Ochrona przed wirusami → Ustawienia → Ochrona** wiersz „Autostart monitora” pokazuje stan i przycisk zmiany. Dotyczy monitora użytkownika, który po zalogowaniu działa bez automatycznej kwarantanny. Autostart można włączyć i wyłączyć podczas pracy monitora. Zmiana dotyczy następnego logowania i nie przerywa obserwacji. Polecenie `./zainstaluj.sh status` sprawdza dowiązanie w `default.target.wants`. Dzięki temu pokazuje `enabled` również wtedy, gdy bieżący monitor uruchomiony z panelu ma w systemd status `transient`.

Zainstalowana kopia zawiera katalogi `panel_ui` oraz `experimental`, więc nie zależy od katalogu roboczego ani `CLAMAV_PANEL_PROJECT`.
Historia, ustawienia, decyzje o alarmach i kwarantanna leżą w `~/.local/share`, `~/.local/state`, `~/.cache` i `~/.config/clamav-panel` i nie są ruszane.
Działający monitor dalej korzysta z wersji, w której go uruchomiono; nowa wersja obowiązuje od jego następnego startu.

### Naprawa i odinstalowanie

Uruchom ponownie `./zainstaluj.sh` z rozpakowanego projektu, aby naprawić pliki programu, polecenie i skrót w menu. Skrypt sprawdza sumy kontrolne przed ponownym użyciem wersji i przed wycofaniem aktualizacji. Przy sprzątaniu starych wersji usuwa tylko rozpoznane pliki instalacji. Dodatkowe pliki i katalogi pozostają na dysku.

Aby usunąć panel, zatrzymaj w nim monitor użytkownika, zamknij panel z zasobnika i uruchom `./zainstaluj.sh uninstall` w katalogu projektu. Skrypt usuwa zainstalowane wersje, skróty i wpisy autostartu panelu oraz monitora. Zachowuje ustawienia, historię, kwarantannę i decyzje o alarmach. Nie usuwa pakietów ClamAV ani nie zmienia usług systemowych.

## Wymagania

Polecenie `./zainstaluj.sh check` tylko sprawdza dostępność narzędzi i import modułów Pythona. Nie sprawdza stanu usług ani aktualności baz wirusów.

Instalator wybiera menedżer pakietów na podstawie `/etc/os-release` lub `/usr/lib/os-release`.

| Rodzina dystrybucji | Kontrola pakietów | Typowa konfiguracja clamd |
| --- | --- | --- |
| Fedora, systemy z rodziny RHEL | `dnf check-update` | `/etc/clamd.d/scan.conf` |
| Debian, Ubuntu, Linux Mint | `apt list --upgradable` | `/etc/clamav/clamd.conf` |
| Arch Linux, Manjaro | `checkupdates` lub `pacman -Qu` | `/etc/clamav/clamd.conf` |
| openSUSE | `zypper list-updates` | `/etc/clamd.conf` |

Panel wybiera istniejący plik konfiguracji spośród powyższych ścieżek, z pierwszeństwem dla ustawień dystrybucji. Sprawdza nazwy jednostek systemd, odczytuje `LocalSocket` i `DatabaseDirectory` oraz szuka `clamd` także w `/usr/sbin`. Po zmianie konfiguracji usług uruchom panel ponownie.

APT, Zypper i zapasowe polecenie `pacman -Qu` korzystają z lokalnych indeksów. Nieaktualny indeks może pominąć nowe wydania. Na Arch Linux narzędzie `checkupdates` z pakietu `pacman-contrib` korzysta z osobnej bazy i wymaga `fakeroot`. Gdy brakuje któregoś z tych narzędzi, panel używa `pacman -Qu`. Na openSUSE Tumbleweed panel podpowiada `zypper dup`, a na Leap `zypper update`.

Uruchom `./zainstaluj.sh install` bez `sudo`. Przed instalacją brakujących **wymaganych** pakietów skrypt wyświetli ich listę i zapyta o zgodę. Wpisz `tak` lub `t`, aby uruchomić menedżer pakietów przez `sudo` z automatycznym zatwierdzeniem transakcji. System może poprosić o hasło. Enter, odmowa lub brak odpowiedzi pomijają instalację pakietów. Skrypt ponownie sprawdzi zależności i zatrzyma się przed zapisaniem panelu, jeśli nadal brakuje wymaganych narzędzi.

Polecenie `./zainstaluj.sh install-deps` uzupełnia same zależności. Pyta osobno o pakiety wymagane i opcjonalne. Dostępność pakietów zależy od wersji systemu i włączonych repozytoriów. Instalator nie dodaje repozytoriów. Przy dostępnym `apt-cache` pomija opcjonalne pakiety bez kandydata w lokalnym indeksie APT. Brak opcjonalnych narzędzi nie blokuje instalacji panelu.

Do uruchomienia i podstawowego skanowania wymagane są Bash, Python 3.10 lub nowszy z sqlite3 i PyQt6 (w tym QtSvg i QtNetwork), `clamscan`, `nice`, `ionice` i standardowe narzędzia systemowe.

Do dodatkowych funkcji służą clamd (usługa `clamd@scan`, `clamav-daemon` lub `clamd`), clamdscan, freshclam, clamonacc (ochrona w tle), systemd, pkexec, setfacl, setpriv, flock, findmnt i lsblk.
Do kafelka sieci: firewalld (`firewall-cmd`), opensnitch (usługa `opensnitch`, `opensnitch-ui`), `ss` (iproute).
W sesji Wayland instalator sprawdza, czy Qt potrafi załadować wtyczkę wyświetlania. W Debianie i Ubuntu dostarcza ją `qt6-wayland`, w Fedorze 45 `qt6-qtbase-gui`, w Arch Linux `qt6-base`, a w openSUSE Tumbleweed `libQt6Gui6`. Panel preferuje Wayland i respektuje własne ustawienie `QT_QPA_PLATFORM`. Gdy dostępny jest również X11, brak wtyczki jest ostrzeżeniem, o ile nie wymuszono Waylanda.

Pozostałe kafelki wykorzystują menedżer pakietów dystrybucji, pomocniczo `getenforce` dla SELinux, `smartctl` (smartmontools), `journalctl`.
Kwarantanna systemowa obsługuje `/var/quarantine` i `/root/quarantine`. Przycisk **Wczytaj z uprawnieniami administratora** odczytuje nazwy plików z obu katalogów przez pkexec na żądanie. Zwykłe odświeżanie czyta tylko `/var/quarantine` z uprawnieniami użytkownika.
Pliki ustawień systemowych (override clamonacc z --fdpass --move=/var/quarantine, wpisy OnAccess* w konfiguracji clamd)
trzeba mieć ustawione osobno, panel ich nie tworzy (poza trybem wielowątkowym i wykluczeniami).

### Sprawdzenie po instalacji

Wykonaj `./zainstaluj.sh status`, a następnie `~/.local/bin/clamav-panel --selftest`. Test uruchamia interfejs i odczytuje lokalne statusy. Wersja bez działającego serwera wyświetlania wymaga `QT_QPA_PLATFORM=offscreen`. Do skanowania potrzebna jest lokalna baza sygnatur ClamAV.

Gdy panel nie może połączyć się z gniazdem clamd, do skanów ręcznych używa `clamscan`. Monitor użytkownika wymaga sesji systemd i cgroup v2. Do limitowania transferu potrzebuje też lokalnego urządzenia blokowego. Polityki AppArmor lub SELinux mogą ograniczać dostęp prywatnego procesu clamd do plików. Zarządzanie regułami sieciowymi dotyczy firewalld i OpenSnitch. Panel nie zmienia konfiguracji UFW.

### SELinux i AppArmor

W trybie **Automatyczny** panel sprawdza, czy SELinux wymusza reguły i czy przełącznik `antivirus_can_scan_system` jest wyłączony. Jeśli oba warunki są spełnione, skan obejmujący katalog domowy lub jego część korzysta z lokalnego `clamscan` z uprawnieniami bieżącego użytkownika. Dotyczy to również skanu obejmującego całe `/home` lub `/`. Skan może potrwać dłużej. Ręczny wybór metody pozostaje w mocy. Odmowa odczytu przez systemowy `clamd` oznacza niepełny skan.

Gdy w systemie jest profil AppArmor `/etc/apparmor.d/usr.sbin.clamd`, monitor i ponowne skanowanie wykorzystują prywatne katalogi robocze w `/tmp` z uprawnieniami `0700`. Na systemach z `/tmp` w pamięci RAM rozpakowanie dużych archiwów zwiększa zużycie pamięci. Raporty i kwarantanna pozostają w dotychczasowych lokalizacjach. Panel nie zmienia profili, trybu wymuszania ani przełączników SELinux.

## Przywracanie i fałszywe alarmy

### Dzienniki AI (opcja domyślnie wyłączona)

Wybierz **Ochrona przed wirusami → Ustawienia → Ochrona → Weryfikuj fałszywe alarmy w dziennikach AI**. Opcja jest wspólna dla panelu i monitora użytkownika. Zmiana obowiązuje od następnego wykrycia, bez ponownego uruchamiania. Ustawienie jest zapisywane lokalnie w `~/.config/clamav-panel/ai-logs`.

Gdy opcja jest wyłączona, ClamAV skanuje dzienniki jak zwykłe pliki. Panel nie analizuje treści rozmów w celu rozpoznawania fałszywych alarmów. Wyłączenie opcji zachowuje wcześniejsze raporty.

Po włączeniu panel i monitor mogą lokalnie odczytywać dzienniki JSONL z `~/.claude/projects` i `~/.codex/sessions`. Monitor może wyciszyć powtórne powiadomienia po dodatkowej kontroli. Nie zmienia to decyzji o kwarantannie.

**Nowe rozmowy Claude Code i Codex.** Panel weryfikuje automatycznie tylko znane wykrycie `Vbs.Downloader.Agent-1388720` w dziennikach użytkownika. Sprawdza ścieżkę, identyfikator rozmowy i strukturę JSONL. Porównuje cytaty z ręcznie sprawdzonymi przykładami oraz znaną listą rozszerzeń z dokumentacji. Dodatkowy skan sprawdza cały oryginał ze wszystkimi dopasowaniami i osobno pozostałe rekordy. Inna sygnatura, nieznany kontekst, zmiana podczas kontroli lub brak jednoznacznego wyniku pozostawiają aktywne ostrzeżenie.

W historii i eksporcie TXT wynik trafia do sekcji „Automatycznie zweryfikowane fałszywe alarmy AI”. W JSON ma oznaczenie `auto_ai` w `false_positives`. Przy kolejnym trafieniu panel ponawia kontrolę. Decyzje automatyczne nie rozszerzają zbioru ręcznie zweryfikowanych przykładów i nie wykluczają dzienników z kolejnych skanów.

W raportach skanów panel oddziela ręcznie zweryfikowane fałszywe alarmy w dziennikach AI od aktywnych wykryć. Każdy taki wpis zachowuje wynik ClamAV i SHA-256. Decyzje są lokalne (tabela `reviewed_logs` w bazie historii). Panel sprawdza dokładną ścieżkę, sygnaturę i skrót treści. Jeśli do niezmienionej, zweryfikowanej treści dopisano pełne rekordy JSONL, panel uruchamia na końcu skanu dodatkowy proces `clamscan`. Sprawdza cały dziennik i oddzielnie wszystkie dopiski od ręcznej weryfikacji. Wcześniejszy alarm pozostaje oznaczony jako fałszywy tylko wtedy, gdy dziennik zgłasza wyłącznie znaną sygnaturę, a dopisek ma wynik OK. Raport oznacza taką kontrolę polem `append_checked`. Zmiana wcześniejszej treści, niepełny zapis, błąd lub przekroczenie czasu kontroli (180 s) pozostawiają aktywny alarm. Limit dziennika to 16 MiB, pojedynczego dopisanego wpisu 1 MiB. Sam format JSONL ani katalog rozmów nie dają wyjątku. Decyzje nie zmieniają konfiguracji ClamAV ani kwarantanny.

### Przywracanie plików

„Przywróć” dopisuje skrót SHA-256 pliku do
`/var/lib/clamav/panel-allow.fp` (wyjątek dla wszystkich identycznych kopii w systemie) i przeładowuje clamd. Cofnięcie: usuń linię z tego
pliku i `sudo clamdscan --reload`.

Jeśli przeładowanie bazy lub zapis pliku się nie powiedzie, panel cofa dodany wpis i ponownie prosi clamd o przeładowanie. Istniejące wpisy zostają zachowane.

## Zakres skanowania
Skan działa z uprawnieniami użytkownika. Panel oddzielnie podaje liczbę niedostępnych ścieżek (jeden katalog może zawierać wiele plików) i innych pominięć, np. plików powyżej 100 MiB. Pomija też dowiązania, puste pliki i wykluczone katalogi. Lista ścieżek trafia do prywatnego katalogu tymczasowego, więc na dużych dyskach potrzeba miejsca na tę listę.

Panel uwzględnia katalogi pamięci podręcznej aplikacji i `~/.cache`, nawet jeśli samo `~/.cache` widnieje na liście wykluczeń. Osobne wykluczenia podkatalogów nadal obowiązują. Nie zmienia to konfiguracji ochrony w tle.

W trybie wielowątkowym (clamdscan lub gniazdo Unix) plik, który zniknął po wpisaniu na listę, trafia do pominiętych. Panel kontynuuje skan, podaje liczbę takich plików i pokazuje pierwszych 50 ścieżek w komunikatach. Błąd dostępu do istniejącego pliku oznacza skan niepełny.

Skan zmian sprawdza katalog domowy od początku ostatniego udanego skanu tego katalogu, całego systemu lub zmian. Wystarczy skan katalogu domowego. Gdy brakuje zapisanej daty, panel szuka w historii ukończonego skanu katalogu domowego. Błąd skanera, anulowanie i pusta lista nie przesuwają tej daty. Pliki, które przekroczyły limity analizy, nie są błędem skanu: panel podaje ich liczbę jako „bez werdyktu”, a ścieżki zapisuje w raporcie. Taki skan nie przesuwa daty skanu zmian, więc kolejny skan zmian sprawdzi je ponownie. Po zmianie uprawnień, usunięciu wykluczenia lub aktualizacji sygnatur warto wykonać pełny skan.

## Profile wydajności i benchmark
Wybierz **Ochrona przed wirusami → Ustawienia → Wydajność** i ustaw profil. Do tych samych ustawień prowadzi przycisk **Wydajność** na karcie skanowania. Oszczędny uruchamia do 2 klientów clamdscan, Zrównoważony do 6, Wydajny do 10, Maksymalny do 14. Automatyczny używa najlepszego wyniku ostatniego ukończonego benchmarku, a przed pierwszym testem używa 6 klientów. Mały skan może potrzebować mniej procesów. Wybranie profilu ustawia również globalny limit MaxThreads w konfiguracji clamd. Priorytet jednowątkowego clamscan i benchmark znajdziesz w **Ustawienia → Wydajność**. Przycisk „Wydajność” na karcie skanu otwiera tę samą stronę.

W zakładce **Wydajność** rozwiń **Metoda skanowania i testy wydajności** i wybierz **Uruchom test**, gdy komputer nie jest obciążony. Po rozgrzewce panel porównuje 2, 4, 6, 8, 10 i 14 klientów w trzech rundach o różnej kolejności. Każda próba wykorzystuje 840 nowych plików tekstowych w prywatnym katalogu w /tmp (około 24 MiB). Mierzony jest czas pracy klientów i skanera, bez generowania próbki. Wynik w plikach/s nie przewiduje czasu skanowania archiwów ani innych dysków.

Po udanym teście panel włącza profil Automatyczny z najwyższą medianą. Profil oraz wyniki zapisuje w ~/.local/state/clamav-panel/performance.json. Anulowanie lub błąd zachowuje poprzednie ustawienia. Próby zmieniają tylko liczbę klientów, przy stałym limicie silnika. Po pomiarach panel dopasowuje MaxThreads do zwycięskiego profilu. Wynik nie zmienia daty skanu ani wykluczeń.

Panel odczytuje bieżący limit z clamd. Gdy zapisany profil i silnik mają różne limity, użyj przycisku „Ustaw …” obok profilu. Samo otwarcie programu nie zmienia ustawień. Zmiana limitu wymaga autoryzacji przez pkexec i na chwilę przerywa ochronę. Panel zapisuje kopię konfiguracji i restartuje clamd oraz aktywną usługę clamav-clamonacc. Przy nieudanym starcie próbuje przywrócić poprzednią konfigurację. Wymagane są też pgrep, awk i flock.

Jeśli OnAccessMaxThreads jest większe lub równe nowemu MaxThreads, panel obniża je do MaxThreads minus jeden. Przy zwiększaniu limitu wraca do wcześniejszego ustawienia, gdy jest już niższe od nowego limitu. Dla domyślnej wartości 5 oznacza to 1 wątek ochrony w tle przy limicie 2 i 3 wątki przy limicie 4. To może spowolnić obsługę plików podczas skanu. Konfiguracje z aktywnym Include wymagają ręcznej zmiany limitu.

## Pomijanie plików niezmienionych
W **Ustawienia → Wydajność** opcja „Pomijaj pliki niezmienione od czystego skanu” jest domyślnie włączona. Pamięć podręczną wykorzystuje tylko metoda „Gniazdo Unix”: panel otwiera plik i przekazuje clamd deskryptor. Wynik OK trafia do `~/.local/state/clamav-panel/clean-cache.sqlite3` tylko wtedy, gdy urządzenie, i-węzeł, rozmiar, mtime i ctime tego deskryptora zgadzają się z listą plików przed analizą i po niej. clamdscan sam otwiera plik po ścieżce, więc jego wyników nie zapamiętujemy. Dlatego przy włączonej opcji tryb automatyczny wybiera gniazdo. Kolejny skan pomija plik o tych samych wartościach. Zmiana treści, uprawnień albo nazwy (ctime) lub podmiana pliku unieważnia dopasowanie po i-węźle. Wyniki wygasają po 10–14 dniach. Urządzenie i i-węzeł wyznaczają stały termin dla danego wpisu. Dotyczy to również wpisów sprzed aktualizacji.

Gniazdo Unix może rozpoznać kopię po SHA-256. Panel oblicza skróty plików od 256 KiB dla rozszerzeń JAR, APK, MSI, EXE, ZIP i DLL oraz plików o rozmiarze znanym z pamięci skrótów. Czyta otwarty deskryptor i sprawdza jego tożsamość przed odczytem i po nim. Między skanami korzysta tylko ze skrótów powiązanych z ważnym wynikiem OK i tą samą wersją ClamAV oraz bazy zgłoszoną przez clamscan. Trafienie po SHA-256 liczy się do sprawdzonych plików, bez przedłużania ważności wyniku.

Gdy pamięć jest włączona, pliki z przekroczonym limitem analizy trafiają przy kolejnym zwykłym skanie na koniec listy, o ile nie zmieniły się od poprzedniego skanu. Panel wielowątkowy uruchamia w tej kolejce do dwóch zadań jednocześnie. Taki plik nadal wymaga sprawdzenia.

W ustawieniach wydajności można osobno wykluczyć cache Firefoksa, Chromium i Google Chrome oraz bazy Local Storage/leveldb aplikacji Claude i Discord. Opcja jest domyślnie wyłączona i dotyczy tylko skanów katalogu domowego. Podpowiedź pokazuje dokładne ścieżki.

Każde wykrycie, plik bez werdyktu i błąd dostępu usuwa plik z pamięci, także przy wyłączonej opcji. Gdy usunięcie się nie uda, panel kasuje całą pamięć. Pamięć działa tylko na lokalnych dyskach (btrfs, ext4, xfs, f2fs, bcachefs). Nie używają jej nośniki wymienne, katalogi w `/run/media` i `/media`, systemy sieciowe ani FUSE. Na takich nośnikach czasy i i-węzły da się podrobić na innym komputerze. Pełny skan systemu, skan zmian i jednowątkowy clamscan nie korzystają z pamięci. Raport podaje liczbę pominiętych plików (`cached`), a skan, który pominął wszystkie pliki, kończy się stanem „Zakończono”.

Plik pamięci podręcznej ma uprawnienia 0600, ale proces działający na koncie użytkownika może ją zmienić, tak samo jak historię skanów. Gdy podejrzewasz infekcję, wyłącz opcję przed skanem.

## Automatyczna ponowna analiza

**Pliki zmieniające się podczas skanowania.** Gdy skan przez gniazdo Unix wykryje zmianę pliku lub jego chwilowe opróżnienie, panel na końcu skanu ponawia kontrolę aktualnej wersji maksymalnie trzy razy. Przed kolejnymi rundami czeka 0,25 s, 0,5 s i 1 s. Do następnej rundy trafiają tylko nadal zmieniające się lub opróżnione pliki. Jeśli plik pozostaje pusty, w trzeciej próbie panel przekazuje go do ClamAV i wymaga potwierdzonego wyniku OK. To działa niezależnie od ustawienia ponowień dla limitów ClamAV.

Po stabilnym wyniku OK panel zalicza plik raz, z aktualnym rozmiarem, bez błędu i bez zapisywania tej wersji w pamięci czystych wyników. Po trzech nieudanych próbach skan pozostaje niepełny. Wykrycia, błędy odczytu i przekroczone limity zachowują własne statusy. Numery prób i ścieżki są w historii oraz w eksporcie TXT i JSON (`changed_details`).

W **Ustawienia → Wydajność** opcja „Ponawiaj analizę po przekroczeniu limitu” jest domyślnie włączona. Panel po głównym skanie powtarza tylko analizy przerwane przez limit ClamAV. Druga runda obejmuje wyłącznie pliki, które ponownie osiągnęły limit. Wykrycia, błędy odczytu i zmiany plików nie uruchamiają następnej rundy.

| Runda | Czas na plik | Poziomy archiwum | Maks. zadań |
| --- | ---: | ---: | ---: |
| 1 | 10 min | 17 | 10 |
| 2 | 30 min | 32 | 8 |

Każda runda uruchamia dodatkowy proces `clamd` na koncie użytkownika z prywatnym gniazdem i bazą z katalogu skonfigurowanego w clamd (domyślnie `/var/lib/clamav`). Panel nie zmienia konfiguracji ani nie restartuje ochrony systemowej. Obie rundy mają limity 100 000 plików wewnętrznych, 512 MiB na plik i 1800 MiB na analizę. Nadal obowiązuje limit 100 MiB przy tworzeniu początkowej listy. Dodatkowy silnik potrzebuje pamięci RAM na sygnatury i miejsca w `/var/tmp` na analizę archiwów. Jeśli nie uda się go uruchomić, panel poda przyczynę i zachowa nierozstrzygnięte wyniki.

Na karcie **Skan** widać numer i postęp rundy, limit czasu, aktywne zadania, liczbę wyników OK, zapisów do pamięci oraz plików bez werdyktu. Limity zadań i pauza w trybie wielowątkowym dotyczą przydzielania następnych plików. Anulowanie zatrzymuje dodatkowy silnik. W historii i eksporcie jest podsumowanie obu rund oraz lista uzyskanych wyników OK.

Przy włączonej pamięci każdy potwierdzony wynik OK z ponownej analizy trafia od razu do bazy dla niezmienionej wersji lokalnego pliku. Panel porównuje SHA-256 kandydatów tego samego rozmiaru i ponownie odczytuje kopię przed użyciem wyniku. Nie stosuje tej optymalizacji na nośnikach USB ani przy wyłączonej pamięci. Pliki, które nadal przekraczają limity, pozostają bez werdyktu.

## Powiadomienia i pomiary

Komunikat „Monitor • Skany bez werdyktu” dotyczy ochrony w tle. „Pokaż pliki” wyświetla ścieżki, przyczyny i liczbę ponowień. Lista jest dostępna lokalnie w prywatnym pliku `$XDG_RUNTIME_DIR/clamav-panel/monitor.unresolved.json` (0600) dla bieżącego uruchomienia. Nie trafia do raportów skanów ręcznych.

Po przekroczeniu czasu monitor sam wraca do pliku po co najmniej 5, 30 i 120 sekundach. Czeka na odpowiedź do 15, 60 i 180 sekund dla zwykłych plików oraz do 210, 240 i 300 sekund dla kosztownych analiz. Po trzech nieudanych próbach ostrzeżenie pozostaje. Nowy zapis może uruchomić kolejną analizę. Wynik OK lub zniknięcie pliku usuwa wpis, a wykrycie pozostaje alarmem. Ponowne uruchomienie monitora rozpoczyna nową sesję i nie potwierdza wyników poprzedniej.

Panel zgłasza każdy problem monitora osobno. Rozpoczęcie i zakończenie rejestracji katalogów nie ponawia ostrzeżeń. Jeśli problem „Skany bez werdyktu” zniknie i wróci, kolejny dymek o nim pojawi się najwcześniej po 30 minutach od poprzedniego w tej sesji panelu. Stan pozostaje widoczny w oknie. Ograniczenie nie obejmuje wykryć zagrożeń.

Historia oraz eksport raportu zawierają czas tworzenia listy i skanowania, które mogą się nakładać, oraz udział trafień w pamięci. Dla gniazda Unix panel zapisuje też liczbę awarii, do 20 ścieżek z najdłuższym czasem obsługi oraz sumę czasu zadań z przekroczonym limitem. Ten czas może przekroczyć czas całego skanu, gdy zadania pracują równolegle. Przed udostępnieniem raportu sprawdź zapisane w nim ścieżki.

## Podczas skanowania
W trybie wielowątkowym panel zaczyna przekazywać pliki do clamd podczas tworzenia listy. Dopóki liczba plików nie jest znana, pasek pokazuje aktywność. Później widać procent, liczbę sprawdzonych plików, średnią prędkość, tempo z ostatnich 15 sekund i przewidywany czas do końca. Średnia obejmuje wyszukiwanie i pomija czas pełnego wstrzymania. Szacunek może się zmieniać, zwłaszcza przy dużych archiwach.

- **Wstrzymaj** zatrzymuje wyszukiwanie i przydzielanie nowych partii. Rozpoczęte partie kończą pracę. Wznawianie działa w tej samej sesji panelu.
- **Limit zadań** zmienia obciążenie tylko podczas bieżącego skanu, od jednego klienta do limitu wybranego profilu. Zmniejszenie limitu następuje w miarę kończenia partii. Nie wymaga hasła ani restartu usług.
- **Anuluj** przerywa skan również podczas pauzy. Nie zmienia daty skanu przyrostowego.

Pauza i limit zadań są dostępne przy skanowaniu przez clamd. Zwykły clamscan czeka na pełną listę plików. Postęp jest również widoczny na stronie głównej i w dymku ikony w zasobniku.

### Statystyki na żywo
Wykres pokazuje ostatnie 60 sekund aktywnego skanowania. Każdy punkt oraz maksimum dotyczą średniej liczby plików na sekundę z okna do 15 sekund. MB/s i GB są szacowane na podstawie rozmiarów plików zebranych przed skanowaniem. Nie mierzą odczytów dysku ani rozpakowanej zawartości archiwów. W trybie clamscan postęp opiera się na komunikatach o rozpoczęciu skanowania plików.

CPU to udział procesu silnika w łącznym czasie procesora komputera. RAM to pamięć rezydentna (RSS). Współdzielony clamd może jednocześnie obsługiwać ochronę w tle i inne skany. Liczba zajętych wątków pochodzi z okresowego odczytu STATS i może uwzględniać samo zapytanie. Brak danych oznaczono kreską.

### Historia i raporty
W nowych raportach rozwiń **Inne pominięcia — ścieżki i przyczyny**, aby zobaczyć wszystkie pozycje z tego licznika. Lista obejmuje pliki powyżej 100 MiB, ścieżki ze znakami CR lub LF, wybrane bezpośrednio dowiązania i wykluczone ścieżki oraz pliki, które zniknęły po utworzeniu listy. Eksport TXT zawiera tę samą listę, a JSON zapisuje ją w polu `omissions` (`path`, `reason`). Starsze raporty zachowują dotychczasowe dane.

W **Ochrona przed wirusami → Historia** znajdziesz skany ręczne rozpoczęte w tej wersji, również anulowane, niepełne i zakończone błędem. Wybierz wpis i kliknij „Zobacz raport” albo dwukrotnie kliknij wiersz. „Eksportuj…” zapisuje pojedynczy raport jako tekst UTF-8 lub JSON. „Usuń wpis” usuwa wyłącznie wybrany raport z historii, bez zmiany daty skanu przyrostowego, plików w kwarantannie ani wyeksportowanych kopii.

„Przegląd” i ikona zasobnika wskazują numer raportu z najnowszym niewyjaśnionym wykryciem. Panel rozróżnia bieżący wynik i wcześniejsze ostrzeżenia. Przy włączonej weryfikacji dzienników AI, jeśli późniejszy raport potwierdza fałszywy alarm dla tej samej wersji dziennika, podsumowanie pomija to konkretne trafienie po sprawdzeniu ścieżki, sygnatury, tożsamości pliku i SHA-256. Pozostałe wykrycia nadal wymagają uwagi. Aby zdjąć ostrzeżenie, uruchom ponownie skan wszystkich wcześniej wskazanych ścieżek z tymi samymi wykluczeniami i montowaniami USB. Jeden raport musi obejmować wszystkie te ścieżki podane wprost, bez wykryć, pominięć, błędów, odmów dostępu i plików bez werdyktu. Sam skan zmian ani wybór wyłącznie katalogu nadrzędnego nie wystarczą. Jeśli starszy raport nie zawiera ścieżek, panel zachowa ostrzeżenie, dopóki raport jest w historii. Ostrzeżenie znika też, gdy żadnego z wykrytych plików nie ma już pod jego ścieżką. Nowe raporty zapisują i-węzeł wykrytych plików: przed zdjęciem ostrzeżenia panel przeszukuje w tle zakres skanu i jeśli znajdzie ten sam plik pod inną nazwą, zostawia ostrzeżenie z nową ścieżką. Pliku przeniesionego poza zakres skanu ani zmienionego po przeniesieniu nie odnajdzie.

Raporty trafiają lokalnie do `~/.local/state/clamav-panel/history.sqlite3`. Baza i eksportowane raporty są tworzone z uprawnieniami 0600. Mogą zawierać ścieżki skanowanych katalogów, wykrytych plików oraz komunikaty błędów. Przejrzyj je przed udostępnieniem. Panel nie zapisuje pełnej listy poprawnie przeskanowanych plików. Benchmark i automatyczna ochrona w tle nie tworzą tu wpisów. Wycofanie wersji programu pozostawia bazę na dysku.

## Skan z wiersza poleceń
`clamav-panel --scan-home` skanuje katalog domowy, a `clamav-panel --scan ŚCIEŻKA…` wskazane pliki i foldery. Jeśli panel działa, polecenie przekazuje skan do jego okna przez gniazdo `$XDG_RUNTIME_DIR/clamav-panel/control` (katalog 0700, gniazdo tylko dla tego użytkownika). Skan przebiega w oknie jak skan z przycisku: z paskiem postępu, metodą i ustawieniami z panelu oraz wpisem w historii. Polecenie wypisuje `OK` albo powód odmowy, np. „Panel już skanuje”, i kończy się kodem 1. Gdy panel nie działa, polecenie go otwiera, czeka na stan clamd i rozpoczyna skan.

## Harmonogram, USB i przeciąganie plików
Wybierz **Harmonogram** na ekranie głównym, **Ochrona przed wirusami → Skan → Zmień harmonogram…** lub **Zmień harmonogram…** z menu ikony w zasobniku. Otworzy się karta **Ustawienia → Harmonogram i USB**. W polu **Częstotliwość** wybierz **Codziennie** lub **Co tydzień**. Przy skanie tygodniowym wybierz dzień tygodnia. Ustaw godzinę i zakres lub odznacz „Włącz automatyczne skanowanie”, żeby wyłączyć plan. „Cofnij zmiany” przywraca ostatnie zapisane ustawienia planu i USB. „Zapisz” zapisuje harmonogram i ustawienia z rozwijanej sekcji **Nośniki USB** lokalnie w `~/.local/state/clamav-panel/schedule.json`. Nie wymaga uprawnień administratora.

- **Harmonogram** jest początkowo wyłączony. Można zaplanować jeden powtarzalny skan codziennie lub w wybranym dniu tygodnia, o lokalnej godzinie. Wybierz katalog domowy, pełny skan, skan zmian po skanie katalogu domowego lub systemu lub własny folder. Gdy trwa skan lub benchmark, plan czeka. Panel musi działać, może być schowany w zasobniku. Nie budzi komputera i nie uruchamia się sam. Po wznowieniu lub ponownym otwarciu nadrabia jeden zaległy termin.
- **USB** wykrywa zamontowane woluminy USB pod `/run/media/`, `/media/` i `/mnt/`. Otwórz pendrive w menedżerze plików, jeśli system nie zamontował go automatycznie. Panel nie montuje ani nie odmontowuje urządzeń. Domyślnie pyta o skan nowego nośnika. Można wybrać skan automatyczny lub tylko ręczny. Nośniki już zamontowane przy starcie można sprawdzić przyciskiem „Skanuj USB”. Jeśli inny skan trwa, podłączony nośnik czeka na jego zakończenie. Odłączenie lub ponowne zamontowanie w trakcie skanowania powoduje zgłoszenie niepełnego skanu. Skan całego systemu wciąż pomija te lokalizacje.
- **Przeciąganie** działa w całym oknie, kiedy skaner jest wolny. Upuść jeden lub kilka lokalnych plików lub folderów. Panel rozpocznie skan i otworzy widok postępu. Linki internetowe nie są pobierane. Powtarzające się ścieżki i pliki zawarte w jednocześnie upuszczonym folderze są sprawdzane raz.

Wszystkie trzy sposoby uruchamiania stosują wykluczenia skanów ręcznych i zapisują raport w Historii. Skanowanie USB, pojedynczych plików i podkatalogów nie zmienia daty odniesienia skanu zmian.

## Metody skanowania
W **Ochrona przed wirusami → Ustawienia → Wydajność → Metoda skanowania i testy wydajności** wybierz „clamdscan”, „Gniazdo Unix” lub „Automatyczny”. Obie metody korzystają z lokalnego clamd i uprawnień użytkownika. Przy bezpośrednim połączeniu panel przesyła otwarte do odczytu deskryptory plików w sesji IDSESSION / FILDES. Podczas dłuższej analizy panel wysyła co 45 s PING, aby utrzymać sesję. Numer odpowiedzi odróżnia PONG od werdyktu dla pliku. Podtrzymanie połączenia nie wydłuża limitu analizy ani 300 s oczekiwania na odpowiedź. Nie uruchamia klienta dla każdej partii. Po problemie z komunikacją ponawia niepotwierdzoną część partii przez clamdscan. Kolejne partie wracają do gniazda do czasu trzeciej awarii w danym skanie. Pojedyncza odpowiedź ERROR dotycząca pliku nie przerywa sesji. W przypadku błędu otwarcia pliku oznacza skan jako niepełny. Rozmiar partii zależy od liczby wolnych zadań i rozmiarów plików. Pliki powyżej 16 MiB trafiają do pojedynczych partii, przy niezmienionym limicie wielkości skanowanego pliku.

„Porównaj metody” wykonuje trzy próby każdej metody przy aktualnym limicie klientów. W każdej próbie generuje 420 plików o tych samych rozmiarach i zmienionej treści. Nie zmienia ustawień usług. Tryb automatyczny wybiera wyższą medianę dla zapisanego limitu, a bez pomiaru korzysta z clamdscan. Osobny „Uruchom benchmark” wciąż testuje liczbę klientów clamdscan. Wyniki na próbkach nie gwarantują takiej samej przewagi na innych plikach.

## Regulacja obciążenia
W zakładce **Wydajność** i podczas skanu wielowątkowego możesz zmienić tryb bez restartu usług. Wybór zostaje zapisany w ustawieniach panelu. Limit zadań wybrany podczas skanowania jest górną granicą tylko dla tego skanu. Rozpoczęte partie kończą pracę przed zmniejszeniem obciążenia.

- **Ręczny** (domyślny) pozostawia wybrany limit.
- **Tryb gry** ogranicza skan do jednego zadania. Można go użyć także bez GameMode.
- **Adaptacyjny** co około 5 sekund sprawdza dostępne sygnały. Zwykle używa połowy limitu, co najmniej jednego zadania. Wraca do pełnego limitu przy bezczynności lub zablokowaniu sesji zgłoszonym przez loginctl. Przy rozładowywaniu baterii albo obciążeniu CPU poza silnikiem od 55% stosuje najwyżej dwa zadania. Od 80°C ogranicza skan do jednego zadania. Aktywny GameMode, temperatura od 90°C lub inne obciążenie CPU od 85% wstrzymują przydzielanie partii. Po zakończeniu gry, spadku temperatury poniżej 82°C i obciążenia poniżej 65% panel zwalnia odpowiednie blokady. Pauza użytkownika wymaga ręcznego wznowienia.

W trakcie skanu panel podaje limit i powód decyzji, a w trybie adaptacyjnym także dostępne pomiary CPU, temperatury i PSI I/O. Z pliku `/proc/pressure/io` pobiera `full avg10`, czyli średni odsetek czasu, gdy wszystkie aktywne zadania czekały na operacje wejścia i wyjścia. To pomiar dla całego systemu. Od 5% panel ogranicza przydział do jednego zadania, a poniżej 2% usuwa to ograniczenie. Rozpoczęte partie kończą pracę. Pauza ma pierwszeństwo.

Tryb adaptacyjny używa odczytów z /proc, /sys, loginctl i opcjonalnego gamemoded. Wykrywa gry korzystające z GameMode. Brak danych z czujnika wyłącza odpowiadającą mu regułę. Temperatura pochodzi z obsługiwanych czujników CPU, a progi są ustawieniami sterowania skanem. Regulacja nie zmienia MaxThreads ani ochrony w tle. Benchmarki zachowują stałe limity testowe.

## Monitor i próby wydajności

Monitor użytkownika sprawdza kontrolery dostępne w sesji systemd. Przy pełnej delegacji prywatny silnik ma limit CPU 75%, pamięci 3 GiB oraz odczytu i zapisu odpowiednio 32 i 8 MiB/s. Bez kontrolera CPU lub I/O silnik zachowuje niski priorytet, bez sztywnego limitu dla danego zasobu. Jeśli brakuje kontrolera pamięci, limit 3 GiB dotyczy przestrzeni adresowej procesu. Szczegóły monitora pokazują te różnice. Panel nie zmienia systemowych zasad delegowania zasobów.

Do operacji administracyjnych potrzebny jest działający agent polkit w sesji graficznej. Gdy nie pojawia się okno hasła, sprawdź agenta i uprawnienia konta. W sesjach Sway bez agenta pulpitu można użyć jednego zgodnego agenta, np. MATE (`mate-polkit` na Ubuntu 24.04). W testowej sesji Sway na Ubuntu samodzielny agent `policykit-1-gnome` przerywał pracę. Nie uruchamiaj drugiego agenta obok działającego agenta pulpitu. W openSUSE polecenie `pkexec` jest w pakiecie `pkexec`, a `lsblk` i `findmnt` w `util-linux-systemd`.

Monitor podaje liczbę luk według przyczyny w bieżącej rejestracji katalogów. Rozróżnia odmowę dostępu, inne urządzenie, ścieżkę niebędącą katalogiem i błąd dowiązania. Liczniki nie zawierają ścieżek. Starsze wersje raportowały wyłącznie sumę, więc panel nie przypisuje im przyczyny.

Przycisk w nagłówku uruchamia albo zatrzymuje systemową usługę `clamav-clamonacc` lub `clamonacc` bez zmiany autostartu. Po potwierdzeniu panel sprawdza, czy plik konfiguracji określa zakres ochrony (`OnAccessIncludePath` lub `OnAccessMountPath`) oraz gniazdo silnika (`LocalSocket` lub `TCPSocket`). Uruchamia clamd i przez clamdscan zleca skan krótkiego tekstu kontrolnego. Dopiero po jego powodzeniu uruchamia clamonacc i sprawdza stan usługi. Jeśli silnik odrzuca podpisy baz, zaktualizuj bazy przez freshclam w tej samej dystrybucji. Zatrzymanie clamonacc pozostawia silnik dostępny dla skanów ręcznych. Zakładka **Ochrona** pokazuje autostart, stan osobnej próby i ostatni pomiar. Włączenie autostartu jest dostępne tylko dla działającej usługi. Zatrzymanie usługi nie wyłącza autostartu. Aktywna usługa sama w sobie nie potwierdza blokowania.

Włączenie wielowątkowości restartuje wyłącznie silnik. Przy błędzie panel wycofuje zmianę pliku gniazda. Po zmianie konfiguracji clamd panel używa try-restart tylko dla działającego monitora. Ręczna lista katalogów nie jest potrzebna do nowych prób.
