# HoneyGraph: How to Run

Commands are for **Windows PowerShell**. Run them from the project folder (the one that contains `pom.xml`).

## 1. What you need

| Requirement | Notes |
|---|---|
| JDK 17 or newer | A JDK, not only a JRE |
| Internet connection | The first build downloads Maven and libraries. The web pages also load charts, graph, map and icon libraries from the internet |
| A web browser | Chrome, Edge or Firefox |
| Port 8080 free | See [Troubleshooting](#9-troubleshooting) to use another port |
| Docker Desktop | Only for the Neo4j option (section 7) |

You do **not** need to install Maven (the project includes `mvnw.cmd`) or a database.

## 2. Check Java

```powershell
java -version
echo $env:JAVA_HOME
```

The version must be 17 or higher. If `JAVA_HOME` is set, the build uses that JDK, so it must also be 17 or higher.
To set it for the current window (use your own JDK folder):

```powershell
$env:JAVA_HOME = "C:\path\to\jdk-17"
```

## 3. Open the project folder

```powershell
cd "C:\path\to\HoneyGraph"
```

## 4. Run the project

Choose **A** or **B**. Settings made with `$env:` last only for that PowerShell window.

### A. Demo mode (recommended for a presentation)

Fills the dashboard with **synthetic** (simulated) attacks.

```powershell
$env:HONEYGRAPH_ADMIN_PASSWORD   = "admin123"
$env:HONEYGRAPH_ANALYST_PASSWORD = "analyst123"
$env:SERVER_ADDRESS              = "127.0.0.1"   # only this computer can connect
$env:HONEYGRAPH_SIMULATOR        = "true"
$env:HONEYGRAPH_DATA_DIR         = "data-demo"   # keeps demo data apart from real data
.\mvnw.cmd spring-boot:run
```

### B. Real data mode

Starts empty, ready for your own honeypot logs. Use a **new PowerShell window**, so demo settings are not carried over.

```powershell
$env:HONEYGRAPH_ADMIN_PASSWORD   = "choose-a-strong-password"
$env:HONEYGRAPH_ANALYST_PASSWORD = "choose-another-one"
$env:SERVER_ADDRESS              = "127.0.0.1"
.\mvnw.cmd spring-boot:run
```

If you set no passwords, random ones are written to `data\initial-credentials.txt`
(or `data-demo\initial-credentials.txt` in demo mode). They change at every start.

`admin123` and `analyst123` are easy to guess. Use them only while `SERVER_ADDRESS` is `127.0.0.1`.

### Wait for startup

The first run takes longer because of the downloads. The app is ready when the log shows:

```
Tomcat started on port 8080 (http)
Started HoneyGraphApplication in ... seconds
```

Keep this window open. A warning that Neo4j is unreachable is normal: the app then saves to files.
The command does not "finish" while the server is running.

## 5. Use it in the browser

1. Open **http://localhost:8080**.
2. Click **Sign in**.
3. Log in with `admin` or `analyst` and the password you set.
4. To add an analyst, click **Sign up as Analyst** on the sign-in page, or open **http://localhost:8080/register**. Admin sign-up is disabled by default.
   - Username: 3 to 32 letters, digits, `.`, `-` or `_` (not case-sensitive)
   - Password: at least 8 characters
   - An admin can do everything an analyst can, and can also delete all data.
   - Accounts are saved in `users.json` in the data folder.

### Load your own data (real data mode)

1. Open **Dataset Imports**.
2. Upload a Cowrie JSON Lines log (`.json`, `.jsonl`, `.log` or `.gz`).
3. Follow progress under **Processing Jobs**.
4. When the job is done, open **Correlation Explorer**.

API documentation: **http://localhost:8080/swagger-ui.html**

## 6. Stop and restart

- **Stop:** press `Ctrl + C` in the server window. If asked `Terminate batch job (Y/N)?`, type `Y`.
- **Restart:** run `.\mvnw.cmd spring-boot:run` again. In a new window, set the `$env:` values again first.
- **Data:** it stays in the data folder. Use the same `HONEYGRAPH_DATA_DIR` to see it again.

### Keep passwords permanently (optional)

Create the file `config\secrets.properties` in the project folder:

```properties
HONEYGRAPH_ADMIN_PASSWORD=your-admin-password
HONEYGRAPH_ANALYST_PASSWORD=your-analyst-password
```

The app reads it at startup when started from the project folder. It is listed in `.gitignore`; do not share it.

## 7. Optional: run with Neo4j using Docker

> A separate live Neo4j smoke check was reported successful during development. The full application Docker image build and reproducible integration evidence remain outstanding (see [VALIDATION.md](VALIDATION.md)).
> The steps above do not require Neo4j.

1. Start Docker Desktop.
2. Stop any HoneyGraph server already using port 8080.
3. Create the settings file:

   ```powershell
   Copy-Item .env.example .env
   notepad .env
   ```

4. Fill in `NEO4J_PASSWORD` (at least 8 characters), `HONEYGRAPH_ADMIN_PASSWORD` and `HONEYGRAPH_ANALYST_PASSWORD`.
5. Build and start:

   ```powershell
   docker compose up --build
   ```

6. Open **http://localhost:8080**. The Neo4j Browser is at **http://localhost:7474**.
7. Stop with `Ctrl + C`, then `docker compose down`. (`docker compose down -v` also **deletes all saved data**.)

Docker publishes port 8080 to your network, so use strong passwords. Set `HONEYGRAPH_REGISTRATION=false`
in `.env` unless you want others to create accounts. Admin sign-up is off in Docker unless you set
`HONEYGRAPH_ADMIN_REGISTRATION=true`. File data and Neo4j data are not shared with each other.

## 8. Build a JAR and run the tests

```powershell
.\mvnw.cmd test        # run the automated tests
.\mvnw.cmd package     # run the tests and build the JAR
java -Xmx3g -jar target\honeygraph-1.0.0.jar
```

To build without tests: `.\mvnw.cmd package -DskipTests`.
The JAR uses the same `$env:` settings as section 4. `-Xmx3g` allows up to 3 GB of memory, for large datasets.
Stop a running server before you start the JAR.

## 9. Troubleshooting

| Problem | Fix |
|---|---|
| `JAVA_HOME` errors or `release version 17 not supported` | Point `JAVA_HOME` to JDK 17 or newer (section 2) |
| `Port 8080 was already in use` | Stop the other server, or run `$env:PORT = "8081"` and open `http://localhost:8081` |
| Cannot find what is using the port | `Get-NetTCPConnection -LocalPort 8080 -State Listen`, then `Get-Process -Id <OwningProcess>`; if it is your old server, `Stop-Process -Id <id>` |
| Download errors on the first run | Check the internet connection or proxy, then run the command again |
| `.\mvnw.cmd` is not recognised | You are not in the project folder (section 3) |
| Wrong username or password | Check which passwords this window set; without them, read `initial-credentials.txt` in the data folder |
| "The page had expired" | The sign-in page was old. Enter your details again |
| Dashboard is empty | Real data mode starts empty. Upload a dataset, or use demo mode |
| Pages have no charts, graph, map or icons | Check the internet connection |
| A registered user cannot sign in | Start with the same `HONEYGRAPH_DATA_DIR` used at sign-up. Accounts are not kept when `HONEYGRAPH_STORAGE=MEMORY` |

## 10. Main settings

| Variable | Default | Meaning |
|---|---|---|
| `HONEYGRAPH_ADMIN_PASSWORD` | random | Password for `admin` |
| `HONEYGRAPH_ANALYST_PASSWORD` | random | Password for `analyst` |
| `HONEYGRAPH_REGISTRATION` | `true` | Allow sign-up at `/register`. Anyone who can reach the app can use it, so set `false` before sharing |
| `HONEYGRAPH_ADMIN_REGISTRATION` | `false` | Allow sign-up as admin only if explicitly enabled. Enable only for isolated demos; admins can delete all data. Existing accounts are unaffected. |
| `HONEYGRAPH_SIMULATOR` | `false` | Generate synthetic demo attacks |
| `HONEYGRAPH_DATA_DIR` | `data` | Where files are saved |
| `HONEYGRAPH_STORAGE` | `AUTO` | `AUTO`, `NEO4J`, `FILE` or `MEMORY` |
| `SERVER_ADDRESS` | all network interfaces | Set `127.0.0.1` for this computer only |
| `PORT` | `8080` | Web port |

See [README.md](../README.md) for the full list and for connecting real honeypot sensors.
