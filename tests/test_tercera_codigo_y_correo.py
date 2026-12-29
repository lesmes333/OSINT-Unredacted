"""Tercera revisión: secretos en el código, protección del correo, RDAP, versiones y estado web. Sin red."""

import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.modules import asset_inventory as ai, codigo_org as co, correo_dns as cd, discovery, dominios_parecidos  # noqa: E402
from scripts.modules import entornos, rdap, utils, versiones  # noqa: E402
from scripts.hooks import comprobar  # noqa: E402

DOM = "ejemplo.com"
EN_CLARO = "contraseña o secreto en claro"
# Inventada y partida, para que ningún control de secretos la confunda con una de verdad.
C = "Verano" + "2026!x"
CUERPO = "\n\n" + "A1b2C3d4E5f6G7h8" * 4 + "\n"


def cabecera(que):
    return f"-----BEGIN {que}-----"


def secretos(ruta, texto):
    return [(s["tipo"], s["gravedad"]) for s in co.analizar_fichero("r", ruta, texto, [])["secretos"]]


class TestSecretos(unittest.TestCase):
    def test_contrasenas_por_formato(self):
        for ruta, texto in (
                ("config/database.php", f"'password' => '{C}',"), ("config/database.php", f"'db' => ['user' => 'a', 'password' => '{C}'],"),
                ("a.php", f"$config['db_password'] = '{C}';"), ("a.rb", f":password => '{C}'"), ("a.rb", f'{{"api_key"=>"{C}"}}'),
                ("site.pp", f"  password => '{C}',"), ("main.go", f'password := "{C}"'), ("main.go", f'var dbPassword string = "{C}"'),
                ("a.ts", f'const password: string = "{C}"'), ("a.ts", f"password?: string | undefined = '{C}'"),
                ("a.kt", f'val password: String = "{C}"'), ("a.rs", f'let password: &str = "{C}";'),
                ("a.py", f'password: Optional[str] = "{C}"'), ("a.cs", f'public string Password {{ get; set; }} = "{C}";'),
                ("a.c", f'char password[] = "{C}";'),
                ("appsettings.json", f'"Default": "Server=db;User Id=sa;Password={C};"'),
                ("a.py", f'psycopg2.connect("host=db dbname=x user=y password={C}")'),
                ("A.java", f'"jdbc:mysql://db/x?user=app&password={C}"'), ("app.properties", f"url=jdbc:mysql://db/x?user=app&password={C}"),
                ("docker-compose.yml", f'  - "DB_PASSWORD={C}"'), ("k8s/a.yaml", f"  - name: DB_PASSWORD\n    value: {C}"),
                ("a.tf", f'{{ name = "DB_PASSWORD", value = "{C}" }}'), ("task.json", f'{{"name": "DB_PASSWORD", "value": "{C}"}}'),
                ("web.config", f'<add key="DbPassword" value="{C}" />'), ("settings.xml", f"<password>{C}</password>"),
                ("a.xml", f'<property name="hibernate.password">{C}</property>'),
                ("a.py", f'os.getenv("DB_PASSWORD", "{C}")'), ("a.py", f'os.environ.get("DB_PASSWORD") or "{C}"'),
                ("a.php", f"env('DB_PASSWORD', '{C}')"), ("a.js", f"process.env.DB_PASSWORD || '{C}'"),
                ("docker-compose.yml", f"      POSTGRES_PASSWORD: ${{DB_PASSWORD:-{C}}}"), ("a.yml", f"password: ${{DB_PASSWORD:{C}}}"),
                ("v.tf", f'variable "db_password" {{\n  type = string\n  default = "{C}"\n}}'), ("a.xml", f"<password><![CDATA[{C}]]></password>"),
                ("a.cs", f'string Password = @"{C}";'), ("a.py", f'password = b"{C}"'),
                ("a.sh", f"export PGPASSWORD={C}"), ("a.sh", f"export PGPASSWORD='{C}'"), ("a.yml", f"  PGPASSWORD: {C}")):
            with self.subTest(ruta, texto=texto):
                self.assertEqual(secretos(ruta, texto + "\n"), [(EN_CLARO, "media")])

    def test_el_nombre_con_el_que_se_guarda_no_es_la_clave(self):
        tunel = 'tuneles = {\n  psk_secret = "vpn-sede-1"\n}\n'
        gestor = 'data "google_secret_manager_secret_version" "psk" {\n  secret = each.value.psk_secret\n}\n'
        self.assertEqual(secretos("a.tf", tunel + gestor), [])
        self.assertEqual(secretos("a.tf", tunel), [(EN_CLARO, "media")])                 # sin gestor, es la clave
        self.assertEqual(secretos("a.tf", f'password = "{C}"\n' + gestor), [(EN_CLARO, "media")])

    def test_una_clave_de_google_en_dos_lineas_es_una(self):
        clave = "AI" + "za" + "Ab3" * 11 + "Zz"
        self.assertEqual([t for t, _ in secretos("a.js", f'const googleApiKey =\n    "{clave}";\n')], ["clave de API de Google"])

    def test_direccion_sin_usuario(self):
        self.assertEqual(secretos("a.py", 'URL = "redis://:' + 'Secreta99x@redis.ejemplo.com:6379/0"'), [("URL con credenciales", "alta")])
        for clave in ("password", "changeme", "${REDIS_PASSWORD}", "{{ clave }}", "%s", "REDIS_PASS", "[YOUR-PASSWORD]", "contraseña"):
            with self.subTest(clave):
                self.assertEqual(secretos("a.py", f'URL = "redis://:{clave}@localhost"'), [])

    def test_claves_privadas(self):
        for ruta, que, sale in (
                ("firma.asc", "PGP PRIVATE KEY BLOCK", [("clave privada PGP", "alta")]), ("k.pem", "PRIVATE KEY", [("clave privada", "alta")]),
                ("k.pem", "ENCRYPTED PRIVATE KEY", [("clave privada con contraseña", "media")]),
                ("k.pem", "RSA PRIVATE KEY", [("clave privada", "alta")]), ("k.asc", "PGP PUBLIC KEY BLOCK", []), ("k.pem", "PUBLIC KEY", [])):
            with self.subTest(que):
                self.assertEqual(secretos(ruta, cabecera(que) + CUERPO), sale)
        # El programa que busca la cabecera no lleva dentro ninguna clave.
        self.assertEqual(secretos("a.py", f'if t.startswith("{cabecera("PGP PRIVATE KEY BLOCK")}"):\n    firmar(t)\n'), [])

        for texto in ("\nCharset: UTF-8\nHash: SHA256\n\n", "\\nVersion: GnuPG v2\\n\\n"):
            self.assertEqual(secretos("k.json", cabecera("PGP PRIVATE KEY BLOCK") + texto + CUERPO.strip()), [("clave privada PGP", "alta")])

    def test_el_control_de_antes_de_subir_ve_las_claves(self):
        rx = dict(comprobar._SECRETOS)["clave privada"]
        for que, sale in (("PGP PRIVATE KEY BLOCK", True), ("PRIVATE KEY", True), ("RSA PRIVATE KEY", True), ("PGP PUBLIC KEY BLOCK", False)):
            self.assertEqual(bool(rx.search(cabecera(que))), sale, que)

    def test_un_fichero_raro_no_para_la_lectura(self):
        pgp = cabecera("PGP PRIVATE KEY BLOCK")
        for ruta, trozo in (("a.js", "${DB_PASSWORD:-a"), ("a.js", "password{get;"), ("a.yaml", "\n"), ("a.js", 'variable "password" {'),
                            ("a.js", pgp + "\nComment:"), ("a.js", pgp + "\\nComment: a "), ("a.xml", "<password><![CDATA[")):
            with self.subTest(trozo):
                ini = time.perf_counter()
                secretos(ruta, trozo * (200_000 // len(trozo)))
                self.assertLess(time.perf_counter() - ini, 5)       # menos de 1 s; antes, de 10 a 150

    def test_lo_mal_escrito_en_otra_lectura_no_se_arrastra(self):
        with tempfile.TemporaryDirectory() as d:
            lector = co.CodigoOrg("x", "acme", d)
            with mock.patch.object(lector, "repos", return_value=[]), mock.patch.object(lector, "_guardar", side_effect=lambda a, e: a), \
                    mock.patch.object(lector, "_cargar_repos", return_value={"dominios": ["ejemplo.com  # tienda", "ejemplo.org"], "repos": {}}):
                self.assertEqual(lector._leer_todo([DOM], None, None, False, 0)["dominios"], [DOM, "ejemplo.org"])

    def test_una_clave_pgp_no_es_la_del_certificado_de_al_lado(self):
        for tipo, con in (("clave privada PGP", False), ("clave privada con contraseña", True), ("clave privada", True)):
            total = {"certificados": [{"donde": "r:certs/web.pem", "caduca_el": "2099-01-01"}],
                     "secretos": [{"tipo": tipo, "donde": "r:certs/otra"}]}
            self.assertEqual(co._certificados_con_clave(total)[0]["con_clave"], con, tipo)

    def test_reserva_para_desarrollo_pesa_menos(self):
        for valor in ("localdev-2026", "django-insecure-9a8b7c6d5e"):
            self.assertEqual(secretos("a.py", f'os.getenv("SECRET_KEY", "{valor}")'), [(EN_CLARO, "baja")], valor)
        for valor in ("Localidad" + "2026!", "Testarossa" + "88!"):
            self.assertEqual(secretos("a.py", f'os.getenv("DB_PASSWORD", "{valor}")'), [(EN_CLARO, "media")], valor)

    def test_inocentes(self):
        inocentes = {
            "a.php": ["'password' => $request->input('password1'),", 'array("password" => "required|min:8")', "'password' => 'min:8|max:255',",
                      "'password' => 'nullable|string|min:12|confirmed',", "'password' => 'sometimes|required_with:email2|min:8',",
                      "'password' => env('DB_PASSWORD2'),", "'password' => env('DB_PASSWORD', ''),", "'password' => bcrypt('x'),",
                      "'password' => 'same:password1',", "'password' => 'regex:/^[a-z0-9]+$/',", "'password' => 'hashed',", "'access_token' => 'App\\\\Models\\\\OAuth2Token',", "'api_key' => '%env(API_KEY2)%',",
                      "'secret' => 'projects/1/secrets/bd/versions/3',", "'password' => 'form.password2',", "$rules['password'] = 'required|min:8';",
                      "'password' => 'trim|required|min_length[8]',", "'password' => \"$password1\",", "'password' => '/auth/password/reset2',",
                      "'password' => ['required', 'min:8'],", "'password' => Hash::make($clave1),", "define('DB_PASSWORD', getenv('X1'));"],
            "a.rb": [':password => params[:password1]', "password: ENV['DB_PASSWORD1']", ":password => 'user_password1'",
                     "ENV.fetch('DB_PASSWORD1')", "validates :password, length: { minimum: 8 }", ":secret => ENV.fetch('SECRET_KEY_2')"],
            "a.go": ["password := os.Getenv(\"DB_PASSWORD1\")", "password := cfg.Password1", "var password string", 'case "password":',
                     'Password string `json:"password1" validate:"required,min=8"`', "secret := vault.Read(ruta1)"],
            "a.ts": ["password: string", "password: string;", "password?: string | undefined;", "interface A { password: string; token2: string }",
                     "const f = password => 'fortaleza2026'", "(password) => 'fortaleza2026'", "password: string = ''", "password: 'required|min:8'", "password: string = '^(?=.*[a-z]).{8,}$'",
                     "password: this.form.value.password1", "if (tipo === 'password') { x = 'texto1234' }", "password: Yup.string().min(8)",
                     "process.env.DB_PASSWORD || ''", "process.env.DB_PASSWORD ?? defecto1", "const url = `redis://:${clave1}@h`",
                     "{ name: 'password', value: form.password1 }", "params.append('password=' + clave1)", "'password=' + clave1 + '&x'"],
            "a.cs": ['Password = @"^(?=.*[A-Z]).{8,}$";', 'case "password" => "Etiqueta1234",', "Password = config[\"Db:Password1\"]", "public string Password { get; set; }",
                     '$"Server={h};Password={clave1};"', '"Server=db;Password={0};"', '"Server=db;Integrated Security=true;"',
                     '"UPDATE t SET host=@h1, password=@password1"'],
            "a.sql": ["SELECT 'password' || 'texto1234'", "SELECT password FROM t WHERE id = 'abcd1234'"],
            "a.scala": ['case "password" => "Etiqueta1234"', 'case "password" => leer(clave1)'],
            "A.java": ["String password = System.getenv(\"DB_PASSWORD1\");", "@Value(\"${db.password1}\")", 'user.setPassword(clave1);',
                       "\"SELECT id FROM t WHERE host=? AND password=:clave1234\"", '"${DB_PASSWORD}"', '"${db.password:}"'],
            "a.kt": ["val password: String", "data class A(val password: String, val id2: String)", "fun f(password: String = clave1)"],
            "a.py": ["PATRONES = {'password': r'^[A-Za-z0-9]{8,}$'}", "password: str", "password: str = Field(min_length=8)", "os.getenv('DB_PASSWORD1')", "os.environ['DB_PASSWORD1']",
                     "os.getenv('DB_PASSWORD', '')", "os.getenv('DB_PASSWORD', 'changeme')", "os.getenv('DB_PASSWORD', 'password123')",
                     "connect(host=cfg.host, password=cfg.password1)", 'connect("bd", host=h, password=self.clave_bd1)',
                     'f"host={h} password={self.clave1}"', '"host=%s password=%s" % (h, clave1)', "client.get_secret('db-password-1')",
                     "print('password: usuario=' + nombre1)", "config('SECRET_KEY')", "password = getpass('Clave1: ')"],
            "docker-compose.yml": ['  - "DB_PASSWORD=${DB_PASSWORD1}"', "  - DB_PASSWORD", "  POSTGRES_PASSWORD: ${DB_PASSWORD:?falta-clave1}",
                                   "  POSTGRES_PASSWORD_FILE: /run/secrets/bd1", '  - "DB_PASSWORD_FILE=/run/secrets/bd1"',
                                   "  X: ${DB_PASSWORD:-${OTRA_CLAVE1}}", "  X: ${DB_PASSWORD:-changeme1}", "  X: ${DB_PASSWORD:+puesta12}"],
            "k8s/a.yaml": ["- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: credenciales-1", "- name: DB_PASSWORD\n  value: {{ .Values.clave1 }}",
                           "- name: DB_PASSWORD\n  value: $(CLAVE_BD1)", "secretName: credenciales-bd-1", "- name: API_KEY\n  value: vault:kv/api1#clave",
                           "- name: DB_PASSWORD\n  value: ENC[AES256_GCM,data:3f9aQ1x=,iv:Zk81=,type:str]", "password: ENC(q9Zk81+x2==)"],
            "a.json": ['{"name": "DB_PASSWORD", "value": "ENC[AES256_GCM,data:3f9aQ1x=]"}', '"password": "ENC[AES256_GCM,data:3f9aQ1x=]"'],
            "a.tf": ['variable "db_password" {\n  default = ""\n}', 'variable "db_password" {\n  type = string\n}\nvariable "zona" {\n  default = "europa-1234"\n}',
                     "password = var.db_password1", "password = random_password.bd1.result", 'password = "${var.clave1}"',
                     'secret = "arn:aws:secretsmanager:eu-west-1:1:secret:x1"', '{ name = "DB_PASSWORD", value = var.clave1 }'],
            "web.config": ['<add key="DbPassword" value="" />', '<add key="DbPassword" value="__DbPassword1__" />', '<add key="PasswordMinLength" value="8" />',
                           '<add key="DbPassword" value="@Microsoft.KeyVault(SecretUri=https://x1/)" />',
                           '"AccountName=devstoreaccount1;AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq=="'],
            "pom.xml": ["<password>${env.CLAVE1}</password>", "<password>{jSMOWnoPFgsHVpMvz5VrIt5kRbzGpI8u+9EF1iFQyJQ=}</password>",
                        "<password></password>", "<password>ENC(q9Zk81+x2==)</password>", '<xs:element name="password" type="xs:string1"/>', "<passwordPolicy>fuerte1234</passwordPolicy>"],
            "a.html": ['<input type="password" name="password" id="password1" class="form-control2">', '<label for="password">Contraseña1</label>',
                       '<input name="password" value="{{ clave1 }}">'],
            "a.sh": ["mysql --host=bd --password=$CLAVE1", "PASSWORD=${1:-}", 'PASSWORD="$(leer clave1)"', "vault kv get -field=password kv/bd1"],
            "lang/es/auth.php": ["'password' => 'Contraseña1234',"], "locales/es.ts": ["password: 'Contraseña1234'"],
            "tests/a.php": [f"'password' => '{C}',"], "a.md": [f"'password' => '{C}',", f"<password>{C}</password>"],
        }
        for ruta, lineas in inocentes.items():
            for texto in lineas:
                with self.subTest(ruta, texto=texto):
                    self.assertEqual(secretos(ruta, f"x\n{texto}\ny\n"), [])


def dns(datos):
    """Zona simulada: {(nombre, tipo): valor, lista de valores o SIN_RESPUESTA}; lo demás no existe."""
    def consultar(nombre, tipo):
        v = datos.get((nombre, tipo))
        if v is None or v == cd.SIN_RESPUESTA:
            return cd.Respuesta(v or cd.AUSENTE)
        return cd.Respuesta(cd.PRESENTE, tuple([v] if isinstance(v, str) else v))
    return consultar


class TestCorreo(unittest.TestCase):
    STS = "version: STSv1\nmode: {}\nmx: {}\nmax_age: 604800\n"

    def analizar(self, politica=None, **mas):
        zona = {(DOM, "MX"): "10 mx1.ejemplo.com.", (DOM, "TXT"): "v=spf1 mx -all",
                (f"_dmarc.{DOM}", "TXT"): "v=DMARC1; p=reject; rua=mailto:d@ejemplo.com"}
        for clave, valor in mas.items():
            zona[{"dmarc": (f"_dmarc.{DOM}", "TXT"), "spf": (DOM, "TXT"), "mx": (DOM, "MX"), "caa": (DOM, "CAA")}[clave]] = valor
        if politica:
            zona[(f"_mta-sts.{DOM}", "TXT")] = "v=STSv1; id=1"
        return cd.analizar_correo_dns(DOM, dns(zona), [], lambda d: (politica, ""))

    def avisos(self, r, control):
        return [(p["prioridad"], p["texto"], p["accion"]) for p in r["problemas"] if p["control"] == control]

    def test_dnssec_no_hereda_la_firma_de_la_terminacion(self):
        for dominio, firmada in (("demo.com.uy", "com.uy"), ("ejemplo.gob.pa", "gob.pa"), ("x.ac.uk", "ac.uk"), ("ejemplo.com", "com")):
            self.assertEqual(cd._dnssec(dominio, dns({(firmada, "DS"): "x", (firmada, "DNSKEY"): "x"}))["estado"], "falta", dominio)
        padre = {(DOM, "DS"): "x", (DOM, "DNSKEY"): "x"}
        self.assertEqual(cd._dnssec("app." + DOM, dns(padre))["estado"], "ok")
        # Con zona propia sin firmar, la firma del dominio del que cuelga no la cubre.
        self.assertEqual(cd._dnssec("app." + DOM, dns({**padre, ("app." + DOM, "NS"): "ns1.example."}))["estado"], "falta")
        self.assertEqual(cd._dnssec("app." + DOM, dns({**padre, ("app." + DOM, "NS"): cd.SIN_RESPUESTA}))["estado"], "sin_comprobar")

    def test_informes_a_otra_empresa_de_la_misma_terminacion(self):
        r = cd._dmarc("demo.com.uy", dns({("_dmarc.demo.com.uy", "TXT"): "v=DMARC1; p=reject; rua=mailto:a@otra.com.uy,mailto:b@x.demo.com.uy"}))
        self.assertEqual(r["informes_sin_permiso"], ["otra.com.uy"])

    def test_dnssec_de_un_alias_no_es_la_de_su_destino(self):
        nombre = cd.dns.name.from_text
        ans = mock.Mock(qname=nombre("app.ejemplo.com"), canonical_name=nombre("app.proveedor.example"), rdtype=cd.dns.rdatatype.NS)
        with mock.patch.object(cd.dns.resolver.Resolver, "resolve", return_value=ans):
            self.assertEqual([cd.consultar_dns("app.ejemplo.com", t).estado for t in ("NS", "DS", "DNSKEY")], [cd.AUSENTE] * 3)

    def test_mta_sts_se_contrasta_con_los_mx(self):
        for politica, estado, dice in (
                (self.STS.format("enforce", "mx1.ejemplo.com"), "ok", "obliga"), (self.STS.format("enforce", "*.Ejemplo.com").replace("\n", "\r\n"), "ok", "obliga"),
                (self.STS.format("enforce", "viejo.otro.example"), "error", "mx1.ejemplo.com"), (self.STS.format("enforce", "*.com"), "error", "mx1"),
                (self.STS.format("testing", "viejo.otro.example"), "debil", "mx1.ejemplo.com"), ("mode: enforce\n", "error", "version: STSv1 y mx y max_age"),
                (self.STS.format("enforce", "mx1.ejemplo.com").replace("604800", "siempre"), "error", "max_age"),
                (self.STS.format("none", ""), "falta", "desactivado"), ("<html>", "error", "no es válida")):
            with self.subTest(politica):
                r = self.analizar(politica)
                self.assertEqual(r["controles"]["mta_sts"]["estado"], estado)
                self.assertIn(dice, r["controles"]["mta_sts"]["detalle"])
                self.assertEqual(bool(self.avisos(r, "MTA-STS")), estado != "ok")
        # Ya está en testing: el consejo no puede ser publicarla en testing.
        self.assertIn("de testing a enforce", self.avisos(self.analizar(self.STS.format("testing", "*.ejemplo.com")), "MTA-STS")[0][2])
        c = self.analizar(self.STS.format("enforce", "x.example"), mx=cd.SIN_RESPUESTA)["controles"]["mta_sts"]
        self.assertEqual((c["estado"], c["consulta"]["estado"]), ("ok", cd.estado.PARCIAL))

    def test_caa_distingue_los_comodines(self):
        for caa, estado, detalle in (
                (['0 issuewild "ca.example"'], "debil", "cualquier autoridad"), (['0 iodef "mailto:a@ejemplo.com"'], "debil", "no limita"),
                (['0 issue "ca.example"', '0 issuewild ";"'], "ok", "solo pueden emitir: ca.example; certificados comodín: ninguna"),
                (['0 issue ";"'], "ok", "solo pueden emitir: ninguna"), (['0 issue "b.example; x=1"', '0 issue "a.example"'], "ok", "a.example, b.example")):
            with self.subTest(caa):
                r = self.analizar(caa=caa)
                self.assertEqual(r["controles"]["caa"]["estado"], estado)
                self.assertIn(detalle, r["controles"]["caa"]["detalle"])
                self.assertEqual(bool(self.avisos(r, "CAA")), estado == "debil")

    def test_dmarc_subdominios_inexistentes(self):
        for etiquetas, texto, accion in (("sp=reject; np=none", "np=none", "np=none"), ("sp=none; np=reject", "que existen (sp=none)", "sp=none"),
                                         ("sp=none", "cualquier nombre", "Quitar sp=none o"), ("sp=none; np=none", "cualquier nombre", "sp=none y np=none")):
            with self.subTest(etiquetas):
                (aviso,) = self.avisos(self.analizar(dmarc=f"v=DMARC1; p=reject; {etiquetas}; rua=mailto:d@ejemplo.com"), "DMARC")
                self.assertEqual(aviso[0], "Media")
                self.assertIn(texto, aviso[1])
                self.assertIn(accion, aviso[2])

    def test_dmarc_en_pruebas_no_pide_lo_que_ya_esta(self):
        for etiquetas, quitar, sobra in (("p=reject; t=y", "quitar t=y", "subir a p=reject"), ("p=reject; pct=0", "quitar pct=0", "subir a p=reject"),
                                         ("p=quarantine; t=y", "quitar t=y", "política a quarantine"), ("p=quarantine; pct=0; t=y", "quitar t=y y pct=0", "política a quarantine"),
                                         ("p=none; t=y", "Quitar también t=y", "ya está publicada")):
            with self.subTest(etiquetas):
                accion = self.avisos(self.analizar(dmarc=f"v=DMARC1; {etiquetas}; rua=mailto:d@ejemplo.com"), "DMARC")[0][2]
                self.assertIn(quitar, accion)
                self.assertNotIn(sobra, accion)

    def test_dmarc_en_pruebas_tambien_deja_sin_efecto_la_de_los_subdominios(self):
        for etiquetas, texto in (("sp=quarantine; t=y", "los subdominios es quarantine y, con t=y"), ("sp=quarantine; pct=0", "con pct=0"),
                                 ("np=quarantine; t=y", "los subdominios que no existen es quarantine"), ("t=y", ""), ("sp=quarantine", None)):
            with self.subTest(etiquetas):
                avisos = self.avisos(self.analizar(dmarc=f"v=DMARC1; p=reject; {etiquetas}; rua=mailto:d@ejemplo.com"), "DMARC")
                self.assertEqual([a[0] for a in avisos], [] if texto is None else ["Media", "Baja"] if texto else ["Baja"])
                self.assertIn(texto or "", avisos[0][1] if avisos else "")

    def test_spf_con_nombres_que_ya_no_existen(self):
        def spf(texto, **zona):
            return cd._spf(DOM, dns({(DOM, "TXT"): texto, **{(f"{n}.example", t): "x" for n, t in zona.items()}}))
        s = spf("v=spf1 a:x1.example a:x2.example/24 mx:x3.example a:%{i}.example -all a:fuera.example")
        self.assertEqual((s["estado"], s["nombres_inexistentes"]), ("ok", ["x1.example", "x2.example", "x3.example"]))
        self.assertEqual(spf("v=spf1 a:x1.example mx:x3.example -all", x1="AAAA", x3="MX")["nombres_inexistentes"], [])
        self.assertEqual(cd._spf(DOM, dns({(DOM, "TXT"): "v=spf1 a:x.example -all", ("x.example", "A"): cd.SIN_RESPUESTA}))["nombres_inexistentes"], [])
        for n, avisa in ((3, ["Baja"]), (2, [])):
            r = self.analizar(spf="v=spf1 " + " ".join(f"a:x{i}.example" for i in range(n)) + " -all")
            self.assertEqual([a[0] for a in self.avisos(r, "SPF")], avisa)
        # Con «mx:» el servidor puede existir: lo que falta es su registro MX.
        for mecanismo, consejo in (("mx", True), ("a", False)):
            (aviso,) = self.avisos(self.analizar(spf="v=spf1 " + " ".join(f"{mecanismo}:x{i}.example" for i in range(3)) + " -all"), "SPF")
            self.assertNotIn("no existen", aviso[1])
            self.assertEqual("«mx:» solo vale" in aviso[2], consejo)


class TestDominioRegistrable(unittest.TestCase):
    def test_terminaciones_compuestas(self):
        for nombre, sale in (("app.demo.com.uy", "demo.com.uy"), ("demo.com.uy", "demo.com.uy"), ("com.uy", "com.uy"), ("a.b.gob.pa", "b.gob.pa"),
                             ("x.y.co.id", "y.co.id"), ("x.y.ac.uk", "y.ac.uk"), ("x.y.go.jp", "y.go.jp"), ("x.y.app.br", "y.app.br"), ("app.ejemplo.com", DOM),
                             ("app.web.es", "web.es"), ("app.go.es", "go.es"), ("a.co.com", "co.com"), ("es", "es")):
            self.assertEqual(rdap.registrable(nombre), sale)
        self.assertEqual(co._dominio_base("www.otra.gub.uy"), "otra.gub.uy")
        self.assertEqual(entornos.classify_environment("api.demo.com.uy", "demo.com.uy")["entorno"], "produccion")
        self.assertEqual(entornos.classify_environment("dev.demo.gob.pa", "demo.gob.pa")["entorno"], "desarrollo")

    def test_no_se_aconseja_analizar_una_terminacion(self):
        for pedido, sale, avisa in (("demo.com.uy", "demo.com.uy", ""), ("www.demo.com.uy", "demo.com.uy", "en vez de www.demo.com.uy"),
                                    ("www.gob.es", "www.gob.es", ""), ("ejemplo.dev.br", "ejemplo.dev.br", ""), ("app.demo.com.uy", "app.demo.com.uy", "administras demo.com.uy")):
            dominio, aviso = utils.dominio_a_analizar(pedido)
            self.assertEqual((dominio, bool(aviso)), (sale, bool(avisa)), pedido)
            self.assertIn(avisa, aviso)
        self.assertEqual(dominios_parecidos.separar("app.demo.com.uy"), ("demo", "com.uy"))

    def test_rdap_pregunta_por_el_dominio(self):
        def preguntas(dominio, conocidos):
            vistas = []

            def get(url, **k):
                nombre = url.rsplit("/", 1)[1]
                vistas.append(nombre)
                return mock.Mock(status_code=200 if nombre in conocidos else 404, json=lambda: {})
            d = discovery.PassiveDiscovery.__new__(discovery.PassiveDiscovery)
            d.domain = dominio
            with mock.patch.object(rdap, "servidores", return_value={"uy": "https://r.example", "com": "https://r.example"}), \
                    mock.patch.object(rdap.requests, "get", side_effect=get):
                r = d._registro_por_rdap("cortado")
            return vistas, "error" in r
        self.assertEqual(preguntas("demo.com.uy", ["demo.com.uy", "com.uy"]), (["demo.com.uy"], False))
        self.assertEqual(preguntas("demo.com.uy", ["com.uy"]), (["demo.com.uy"], True))
        self.assertEqual(preguntas("app.ejemplo.com", [DOM]), (["app.ejemplo.com", DOM], False))


class TestVersionesYWeb(unittest.TestCase):
    def test_una_rama_acabada_sin_fecha_no_vale(self):
        ramas = [{"cycle": "4", "latest": "4.0.0", "eol": False}, {"cycle": "3", "latest": "3.7.1", "eol": "2030-01-01"},
                 {"cycle": "1", "latest": "1.12.4", "eol": True}, {"cycle": "2", "latest": "2.2.4", "eol": None}]
        for version, sale in (("1.11.0", "4.0.0"), ("2.1.0", "4.0.0"), ("3.1.0", "3.7.1")):
            self.assertEqual(versiones.objetivo("jquery", version, {"jquery": {"ramas": ramas}}, "2026-12-28"), sale)

    def test_un_error_de_peticion_no_es_funcionar_bien(self):
        def web(puerto, status, **k):
            esquema = "https" if puerto == 443 else "http"
            return ai.classify_web_state({"host": "a.ejemplo.com", "_dominio": DOM, "resuelve": True, "ips": ["192.0.2.1"],
                                          "http": [{"url": f"{esquema}://a.ejemplo.com:{puerto}/", "status": status}],
                                          "puertos_abiertos": [{"puerto": puerto}], **k}, {})
        self.assertIn("puede ser una API", web(443, 400)["detalle"])
        self.assertIn("ha limitado nuestras peticiones", web(443, 429)["detalle"])
        self.assertEqual(web(443, 400)["estado"], "ok")
        self.assertEqual(web(80, 429, puertos_comprobados=True)["estado"], "solo_http")
        # Sin haber mirado el 443, o con un certificado válido en él, no se dice que falte el HTTPS.
        self.assertEqual(web(80, 429)["estado"], "ok")
        self.assertEqual(web(80, 400, puertos_comprobados=True, tls={"comprobado": True, "valido": True})["estado"], "ok")


if __name__ == "__main__":
    unittest.main()
