// RUN: make seam
// RUN-SOME: java -cp build/seam:... PluginsTest "a store name must be a valid tag"
//
// THE PLUGIN SEAM, from both sides.
//
// Moving the provider kinds that open sockets and spawn processes out of the
// core made a consumer's PLUGIN LIST load-bearing: a kind nobody passed in is
// not in the catalog, and a chain naming it is refused. That is the intended
// behaviour, and it means a consumer can be broken without a single
// conformance test noticing - the conformance suite passes every plugin to
// every chain it builds, so it can never see a missing one. So the full set
// is pinned here: it holds every kind, every kind builds, and the CLI passes
// it.
//
// The scala half of the seam is a LINKING one, so the boundary tests below
// work on the compiled jars rather than on the source: a class loader over
// the core jar alone, and the bytes of the entries in it. `make check-core`
// runs test/CoreOnly.scala against the same classpath as a whole program;
// this file is the assertions.
//
// A translation of python/tests/test_plugins.py, which is the model.

import java.io.File
import java.net.URL
import java.net.URLClassLoader
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Paths
import java.nio.file.attribute.PosixFilePermissions
import java.util.zip.ZipFile
import scala.collection.immutable.ListMap
import scala.collection.mutable.ListBuffer
import scala.jdk.CollectionConverters.*
import scala.util.Using

import voxgig.plugin.PluginError
import voxgig.plugin.VStr

import com.voxgig.sekreto.AuthSpec
import com.voxgig.sekreto.BUILTINS
import com.voxgig.sekreto.Json
import com.voxgig.sekreto.KINDS
import com.voxgig.sekreto.Provider
import com.voxgig.sekreto.ProviderSpec
import com.voxgig.sekreto.Refuse
import com.voxgig.sekreto.Sekreto
import com.voxgig.sekreto.SekretoError
import com.voxgig.sekreto.optionsof
import com.voxgig.sekreto.providerplugin
import com.voxgig.sekreto.specof

import com.voxgig.sekreto.plugins.Plugins
import com.voxgig.sekreto.plugins.hashicorp

object PluginsTest:

  private val PLUGINS = List(
    "awsparams",
    "awssecrets",
    "azuresecrets",
    "boru",
    "doppler",
    "gcpsecrets",
    "hashicorp",
    "infisical",
    "minivault",
    "onepassword",
    "secretspec",
  )

  private val EVERY = (List("dotenv", "env", "file", "memory") ++ PLUGINS).sorted

  // ONE FILE PER PLUGIN, and the two AWS kinds share theirs because they
  // share the whole of the signing machinery. A scala 3 file's top-level
  // definitions live in a synthetic `<File>$package` class, so these are the
  // class names the boundary tests below ask a class loader for.
  private val KINDFILES = List(
    "Aws",
    "Azuresecrets",
    "Boru",
    "Doppler",
    "Gcpsecrets",
    "Hashicorp",
    "Infisical",
    "Minivault",
    "Onepassword",
    "Secretspec",
  )

  // --------------------------------------------------------- the harness

  private var only: Option[String] = None
  private var passcount = 0
  private var failcount = 0

  private class Failed(message: String) extends RuntimeException(message)

  // An expiry is read as the canonical's Number() reads it. Each row is a
  // text and the seconds from now to its renew time there: never, a count,
  // or 1e30 for a time past any process, which a clock of whole
  // milliseconds holds as never.
  private val EXPIRIES = List(
    ("plain", "3600", "3540"),
    ("spaces", " 3600 ", "3540"),
    ("tabnl", "\t3600\n", "3540"),
    ("lead-nbsp", "\u00a03600", "3540"),
    ("trail-ideosp", "3600\u3000", "3540"),
    ("lead-feff", "\ufeff3600", "3540"),
    ("lead-ls", "\u20283600", "3540"),
    ("lead-nel", "\u00853600", "never"),
    ("trail-nel", "3600\u0085", "never"),
    ("lead-zwsp", "\u200b3600", "never"),
    ("hex", "0x10", "1"),
    ("hex-upper", "0X1F4", "440"),
    ("hex-spaces", " 0x1F4 ", "440"),
    ("octal", "0o1750", "940"),
    ("binary", "0b1111101000", "940"),
    ("hex-neg", "-0x10", "never"),
    ("hex-plus", "+0x10", "never"),
    ("hex-empty", "0x", "never"),
    ("hex-float", "0x1p10", "never"),
    ("octal-bad", "0o8", "never"),
    ("binary-bad", "0b2", "never"),
    ("exp", "1e3", "940"),
    ("exp-upper", "1E3", "940"),
    ("exp-plus", "1e+3", "940"),
    ("exp-neg", "1e-3", "1"),
    ("exp-empty", "1e", "never"),
    ("exp-only", "e3", "never"),
    ("point-lead", ".5e4", "4940"),
    ("point-trail", "5000.", "4940"),
    ("point-trail-exp", "5.e3", "4940"),
    ("point-only", ".", "never"),
    ("half", "0.5", "1"),
    ("plus", "+3600", "3540"),
    ("minus", "-3600", "never"),
    ("plus-only", "+", "never"),
    ("plus-space", "+ 3600", "never"),
    ("two-signs", "--3600", "never"),
    ("infinity", "Infinity", "never"),
    ("plus-infinity", "+Infinity", "never"),
    ("minus-infinity", "-Infinity", "never"),
    ("infinity-lower", "infinity", "never"),
    ("inf", "inf", "never"),
    ("nan-lower", "nan", "never"),
    ("nan", "NaN", "never"),
    ("underscore", "1_000", "never"),
    ("suffix-d", "1000d", "never"),
    ("suffix-f", "1000f", "never"),
    ("suffix-n", "1000n", "never"),
    ("suffix-l", "1000L", "never"),
    ("arabic-digits", "\u0661\u0660\u0660\u0660", "never"),
    ("fullwidth-digits", "\uff11\uff10\uff10\uff10", "never"),
    ("empty", "", "never"),
    ("blank", "   ", "never"),
    ("comma-group", "1,000", "never"),
    ("comma-point", "1000,5", "never"),
    ("trailing-text", "3600abc", "never"),
    ("inner-space", "36 00", "never"),
    ("huge-exp", "1e400", "never"),
    ("big", "1e30", "1e30"),
    ("big-digits", "1000000000000000000000000000000", "1e30"),
    ("lead-zeros", "00500", "440"),
    ("zero", "0", "never"),
    ("neg-zero", "-0", "never"),
    ("true-text", "true", "never"),
    ("null-text", "null", "never"),
  )

  // The reader is private to the plugins' package.
  private val RENEWTIME = Class
    .forName("com.voxgig.sekreto.plugins.Httpjson$package")
    .getMethod("renewtime", classOf[Option[?]])

  private def leadof(value: Json): String =
    val at = RENEWTIME.invoke(null, Some(value)).asInstanceOf[Long]
    val ahead = (at.toDouble - System.currentTimeMillis.toDouble) / 1000.0

    if Long.MaxValue == at then "never"
    else if !(0 < ahead) then "past"
    else if 1e9 <= ahead then "1e30"
    else math.round(ahead).toString

  private def agrees(wanted: String, got: String): Boolean =
    wanted == got || ("1e30" == wanted && "never" == got)

  private def testcase(name: String)(body: => Unit): Unit =
    if only.exists(_ != name) then return

    try
      body
      passcount += 1
      println(s"ok   - $name")
    catch
      case err: Throwable =>
        failcount += 1
        println(s"FAIL - $name")
        val text = Option(err.getMessage).getOrElse(err.toString)
        println("       " + text.replace("\n", "\n       "))

  private def eq[T](want: T, got: T, what: String = ""): Unit =
    if want != got then throw Failed(s"$what\n  want: $want\n  got:  $got")

  private def ok(what: String, condition: Boolean): Unit =
    if !condition then throw Failed(what)

  /** The message of the SekretoError `body` must raise. */
  private def refusal(body: => Unit): String =
    try
      body
      throw Failed("no SekretoError was raised")
    catch case err: SekretoError => Option(err.getMessage).getOrElse("")

  // ------------------------------------------------------- the classpath
  //
  // The jars this run was given, which is how the boundary tests reach the
  // artifacts rather than the source. `make seam` puts the core jar, the
  // plugins jar, voxgig/plugin and the scala runtime on it.

  private val CLASSPATH: List[String] =
    System.getProperty("java.class.path").split(File.pathSeparator).toList

  private def jar(name: String): String =
    CLASSPATH
      .find(_.endsWith(name))
      .getOrElse(throw Failed(s"$name is not on the classpath: $CLASSPATH"))

  /** The scala runtime, which `java -cp` does not supply of itself. Every
    * loader below needs it, and the core is no more able to run without it
    * than a kotlin core is without kotlin-stdlib.
    */
  private def runtime: List[String] =
    CLASSPATH.filter: entry =>
      val base = File(entry).getName
      base.startsWith("scala3-library") || base.startsWith("scala-library")

  private def coreonly: List[String] = List(jar("voxgigplugin.jar"), jar("sekreto.jar")) ++ runtime

  private def withplugins: List[String] = coreonly ++ List(jar("sekreto-plugins.jar"))

  private def urls(paths: List[String]): Array[URL] =
    paths.map(path => File(path).toURI.toURL).toArray

  /** A class loader over exactly these jars - the PLATFORM loader as its
    * parent, so nothing on this run's own classpath leaks into it.
    */
  private def loaderover(paths: List[String]): URLClassLoader =
    URLClassLoader(urls(paths), ClassLoader.getPlatformClassLoader)

  /** A loader that records every plugin class asked of it. */
  private class Recorder(paths: List[String])
      extends URLClassLoader(urls(paths), ClassLoader.getPlatformClassLoader):

    val asked = ListBuffer.empty[String]

    override def loadClass(name: String, resolve: Boolean): Class[?] =
      if name.startsWith("com.voxgig.sekreto.plugins.") && !asked.contains(name) then
        asked += name
      super.loadClass(name, resolve)

    /** The plugin FILES whose synthetic class was loaded, by their name.
      *
      * BOTH SPELLINGS OF IT. A scala 3 file's top-level definitions live in a
      * module `<File>$package$` with static forwarders on a class
      * `<File>$package`; a call from scala reaches the module, a call through
      * reflection reaches the forwarder, and either one means the file was
      * loaded.
      */
    def files(): List[String] = asked.toList
      .map(_.stripPrefix("com.voxgig.sekreto.plugins."))
      .filter(_.contains("$package"))
      .map(_.takeWhile(_ != '$'))
      .distinct
      .sorted

  /** A static top-level definition, read off its file's synthetic class in
    * another loader - which is what `import ...plugins.hashicorp` compiles
    * to a call of, and so is the loading a consumer's import really does.
    */
  private def toplevel(loader: ClassLoader, cls: String, name: String): Any =
    Class.forName(cls, true, loader).getMethod(name).invoke(null)

  /** How long a list from ANOTHER LOADER is.
    *
    * Reflectively, because it has to be: an isolated loader carries its own
    * scala runtime, so the `List` it hands back is a different class from
    * this run's `List` and a cast to it throws. That the two are unrelated is
    * the whole point of the loader - it is what makes the boundary tests
    * statements about the artifact rather than about this classpath.
    */
  private def count(list: Any): Int =
    list.getClass.getMethod("length").invoke(list).asInstanceOf[Integer].intValue

  def main(args: Array[String]): Unit =
    if args.nonEmpty then only = Some(args(0))

    // ------------------------------------------------- the full set

    testcase("the full set holds every kind"):
      eq(PLUGINS, Plugins.ALL.map(_.name).sorted, "Plugins.ALL")
      eq(KINDS.builtin, BUILTINS.map(_.name), "BUILTINS")
      eq(PLUGINS, KINDS.plugin.sorted, "KINDS.plugin")
      eq(11, Plugins.ALL.length, "eleven plugins")

    // Naming a kind is not enough: a kind can be in the catalog and still
    // fail to build. Construction is what the CLI does before any network.
    testcase("every kind builds from a spec"):
      // One spec that satisfies every kind's configuration check. The
      // vault's file is not opened here: its handle is lazy, and nothing
      // reaches a store until a lookup.
      val chain = EVERY.map: kind =>
        ProviderSpec(
          kind = kind,
          addr = Some("http://127.0.0.1:8200"),
          token = Some("t"),
          dir = Some("/tmp"),
          file = Some("/tmp/.env"),
          values = Some(Map.empty),
          passphrase = Some("p"),
        )

      val secrets = Sekreto(providers = chain, plugins = Plugins.ALL)

      eq(EVERY, secrets.stores(), "stores")
      eq(EVERY, secrets.host.list.keys, "host.list")
      eq(Set(VStr("live")), secrets.host.list.entries.values.toSet, "every instance live")
      secrets.close()

    testcase("the CLI passes the full set"):
      val src = String(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get("cli/Cli.scala")))
      ok(
        "Cli.scala imports the full set",
        src.contains("import com.voxgig.sekreto.plugins.Plugins"),
      )
      ok("Cli.scala passes the full set", src.contains("Plugins.ALL"))

    // ------------------------------------------- what a consumer sees

    testcase("one plugin is enough for a chain that names only it"):
      val secrets = Sekreto(
        providers = List(
          ProviderSpec(kind = "memory", values = Some(Map("API_TOKEN" -> "tok01"))),
          ProviderSpec(
            kind = "hashicorp",
            name = Some("prod"),
            addr = Some("https://vault.example.com"),
            token = Some("t"),
          ),
        ),
        plugins = List(hashicorp),
      )

      eq(List("memory", "prod"), secrets.stores(), "stores")
      eq(
        List("memory", "hashicorp:https://vault.example.com/secret"),
        secrets.sources(),
        "sources",
      )
      eq("tok01", secrets.get("api.token"), "the chain answers")

      // The plugin host is what the chain is made of, and it reads like the
      // chain: the kind, or kind$store for a named store.
      eq(
        ListMap("hashicorp$prod" -> VStr("live"), "memory" -> VStr("live")),
        ListMap.from(secrets.host.list.keys.map(key => (key, secrets.host.list.at(key)))),
        "host.list",
      )
      eq(
        List("dotenv", "env", "file", "hashicorp", "memory"),
        secrets.catalog.names,
        "catalog",
      )
      secrets.close()

    testcase("a kind that was not passed in is refused, naming the fix"):
      eq(
        "sekreto: unknown provider kind: doppler" +
          " (available: dotenv, env, file, hashicorp, memory)" +
          " - doppler is a sekreto plugin, not built in: pass it in the plugins option",
        refusal(
          Sekreto(
            providers = List(ProviderSpec(kind = "doppler", token = Some("t"))),
            plugins = List(hashicorp),
          ),
        ),
        "a plugin that was not passed",
      )

      // A kind nobody ships is a typo, and gets no such hint.
      eq(
        "sekreto: unknown provider kind: vualt (available: dotenv, env, file, memory)",
        refusal(Sekreto(providers = List(ProviderSpec(kind = "vualt")))),
        "a typo",
      )

    // Two providers MAY share a store name - a directed read walks both, and
    // the spec pins it - but an instance ref may not, so the second gets a
    // numbered tag from the host and keeps its store name.
    testcase("a repeated store name keeps the store and numbers the instance"):
      val secrets = Sekreto(
        providers = List(
          ProviderSpec(kind = "memory", values = Some(Map.empty)),
          ProviderSpec(kind = "memory", values = Some(Map("API_TOKEN" -> "second"))),
          ProviderSpec(kind = "memory", name = Some("pair"), values = Some(Map.empty)),
          ProviderSpec(
            kind = "memory",
            name = Some("pair"),
            values = Some(Map("API_TOKEN" -> "pair2")),
          ),
        ),
      )

      eq(List("memory", "pair"), secrets.stores(), "stores")
      eq(
        List("memory", "memory$1", "memory$2", "memory$pair"),
        secrets.host.list.keys,
        "host.list",
      )
      eq("second", secrets.getfrom("memory", "api.token"), "the second memory answers")
      eq("pair2", secrets.getfrom("pair", "api.token"), "the second pair answers")
      secrets.close()

    testcase("a store name must be a valid tag"):
      eq(
        "sekreto: invalid store name: my store",
        refusal(
          Sekreto(providers =
            List(ProviderSpec(kind = "memory", name = Some("my store"), values = Some(Map.empty))),
          ),
        ),
      )

    // A provider that refuses its own configuration raises a SekretoError
    // from inside the plugin's `define`. The spec pins that message byte for
    // byte, so it must come back out of the host as itself - not wrapped as
    // plugin_define_failed, and not as a PluginError.
    testcase("a SekretoError raised in define comes back out as itself"):
      eq(
        "sekreto: hashicorp: unsupported kv version: 3",
        refusal(
          Sekreto(
            providers = List(
              ProviderSpec(
                kind = "hashicorp",
                addr = Some("http://127.0.0.1:1"),
                token = Some("t"),
                kv = Some(3),
              ),
            ),
            plugins = List(hashicorp),
          ),
        ),
      )

    // A document's `iterations` is none given, a count a stretch runs, or
    // -1, which the vault refuses.
    testcase("a document's round count is a count or none"):
      val cases = List[(String, Option[Int])](
        "null" -> None, "0" -> None, "\"\"" -> None, "false" -> None,
        "1" -> Some(1), "1000" -> Some(1000), "1000.0" -> Some(1000),
        "2147483647" -> Some(2147483647), "1.5" -> Some(-1), "\"5\"" -> Some(-1),
        "\"five\"" -> Some(-1), "true" -> Some(-1), "[1000]" -> Some(-1),
        "{\"a\":1}" -> Some(-1), "-1" -> Some(-1), "2147483648" -> Some(-1),
        "4294967297" -> Some(-1), "1e21" -> Some(-1),
      )

      eq(None, specof(voxgig.plugin.Json.parse("""{"kind":"minivault"}""")).iterations, "absent")

      for (written, want) <- cases do
        val read = specof(
          voxgig.plugin.Json.parse(s"""{"kind":"minivault","iterations":$written}"""),
        )
        eq(want, read.iterations, written)

    // A document's kv reaches the store's check as it was written, by
    // `specof` and by `kvjson` alike. Read as an Int on the way, "two"
    // passed for none given and 1.5 for version 1.
    testcase("a document's kv is judged as written"):
      val cases = List(
        "1" -> "",
        "2" -> "",
        "1.0" -> "",
        "null" -> "",
        "0" -> "",
        "\"\"" -> "",
        "false" -> "",
        "3" -> "3",
        "1.5" -> "1.5",
        "\"two\"" -> "two",
        "\"1\"" -> "1",
        "true" -> "true",
        "-1" -> "-1",
        "4294967297" -> "4294967297",
        "[1]" -> "[1]",
        "{\"a\":1}" -> "{\"a\":1}",
      )

      for (written, refused) <- cases do
        val read = specof(
          voxgig.plugin.Json.parse(
            s"""{"kind":"hashicorp","addr":"http://127.0.0.1:1","token":"t","kv":$written}""",
          ),
        )
        val set = ProviderSpec(
          kind = "hashicorp",
          addr = Some("http://127.0.0.1:1"),
          token = Some("t"),
          kvjson = Some(written),
        )

        for spec <- List(read, set) do
          val got =
            try refusal(Sekreto(providers = List(spec), plugins = List(hashicorp)))
            catch case _: Failed => ""

          eq(
            if refused.isEmpty then "" else s"sekreto: hashicorp: unsupported kv version: $refused",
            got,
          )

    // Options can hold a number that JSON has no text for. An infinite kv is
    // no version, and NaN is none given, as the address asked shows.
    testcase("an infinite kv is no version"):
      val cases = List(
        Double.PositiveInfinity -> "sekreto: hashicorp: unsupported kv version: Infinity",
        Double.NegativeInfinity -> "sekreto: hashicorp: unsupported kv version: -Infinity",
        Double.NaN -> "asked http://127.0.0.1:1/v1/secret/data/api",
      )
      val base =
        ProviderSpec(kind = "hashicorp", addr = Some("http://127.0.0.1:1"), token = Some("t"))

      for (held, want) <- cases do
        val read = specof(optionsof(base).setting("kv", voxgig.plugin.VNum(held)))
        val secrets =
          () => Sekreto(
            providers = List(read),
            plugins = List(hashicorp),
            refuse = Some((_, url) => Some(SekretoError("asked " + url))),
          )

        eq(want, refusal(secrets().get("api.token")))

    // ...and any other error is not sekreto's to rewrite: it surfaces as the
    // host reports it, naming the instance and the cause.
    testcase("any other error raised in define is the host's report of it"):
      val broken = providerplugin("broken", _ => throw IllegalStateException("boom"))

      val err =
        try
          Sekreto(providers = List(ProviderSpec(kind = "broken")), plugins = List(broken))
          throw Failed("no error was raised")
        catch case caught: PluginError => caught

      eq("plugin_define_failed", err.code, "code")
      ok(s"names the cause: ${err.getMessage}", err.getMessage.contains("boom"))
      ok(s"names the instance: ${err.getMessage}", err.getMessage.contains("broken"))

    testcase("a custom kind is one providerplugin call"):
      class Shouty(values: Map[String, String]) extends Provider:
        override def lookup(name: String): Option[String] = values.get(name.toUpperCase)
        override def describe(): String = "shouty"

      val shouty = providerplugin("shouty", spec => Shouty(spec.values.getOrElse(Map.empty)))

      val secrets = Sekreto(
        providers =
          List(ProviderSpec(kind = "shouty", values = Some(Map("API.TOKEN" -> "loud")))),
        plugins = List(shouty),
      )

      eq("loud", secrets.get("api.token"), "the custom kind answers")
      eq(List("shouty"), secrets.host.list.keys, "host.list")
      secrets.close()

    // A plugin that names a built-in kind replaces it: that is how a host
    // substitutes an implementation, and never an accident, because the four
    // names are documented.
    testcase("a plugin may replace a built-in kind"):
      class Replaced extends Provider:
        override def lookup(name: String): Option[String] = Some("replaced")
        override def describe(): String = "memory"

      val secrets = Sekreto(
        providers =
          List(ProviderSpec(kind = "memory", values = Some(Map("API_TOKEN" -> "original")))),
        plugins = List(providerplugin("memory", _ => Replaced())),
      )

      eq("replaced", secrets.get("api.token"))
      eq(4, secrets.catalog.names.length, "still four kinds")
      secrets.close()

    testcase("close tears the chain down and keeps redaction"):
      val secrets = Sekreto(providers =
        List(ProviderSpec(kind = "memory", values = Some(Map("API_TOKEN" -> "tok01")))),
      )
      eq("tok01", secrets.get("api.token"))

      secrets.close()

      eq(0, secrets.host.list.keys.length, "the host is empty")
      eq(List.empty, secrets.stores(), "no stores")
      eq(None, secrets.tryget("api.token"), "nothing answers")
      eq("token=[redacted]", secrets.redact("token=tok01"), "redaction survives")

    // A definition that is not a `providerplugin` - one whose `define`
    // exports no provider - is refused by name. plugin's `run` simply returns
    // when a definition has no callback, so without this check the chain
    // would carry a hole and the first lookup would blame the wrong thing.
    // This is scala's shape of python's "a module passed as a plugin is
    // refused": the mistake a static type system still lets through.
    testcase("a definition that exports no provider is refused"):
      eq(
        "sekreto: plugin shouty exported no provider",
        refusal(
          Sekreto(
            providers = List(ProviderSpec(kind = "shouty")),
            plugins = List(voxgig.plugin.Definition(name = "shouty")),
          ),
        ),
      )

    // ...and a chain entry that is neither a provider nor a spec is refused
    // by name too. `providers` is typed `List[Provider | ProviderSpec]`, but
    // a union is a compile-time guarantee and the JVM erases it: the
    // constructor's bytecode signature is `List<Object>`, so a java, kotlin
    // or clojure caller - or a scala one behind an unchecked cast - can pass
    // whatever it likes, and did, as a `scala.MatchError` naming neither the
    // library nor the fix. Reached the way such a caller reaches it: through
    // the erased signature.
    testcase("a chain entry that is neither is refused, even from outside scala"):
      val smuggled = List("i am not a provider").asInstanceOf[List[Provider | ProviderSpec]]

      eq(
        "sekreto: not a provider or a provider spec: i am not a provider",
        refusal(Sekreto(providers = smuggled)),
      )

      eq(
        "sekreto: not a provider or a provider spec: ",
        refusal(Sekreto(providers = List(null).asInstanceOf[List[Provider | ProviderSpec]])),
      )

    // The spec crosses the boundary as plugin's own value model - a sealed
    // hierarchy of null, boolean, number, string, list and map - and comes
    // back typed. A field added to `optionsof` and forgotten in `specof`
    // would be lost in silence, and only for the kinds no conformance case
    // exercises.
    testcase("a provider spec survives the plugin boundary"):
      val refusing: Refuse = (_, _) => None
      val full = ProviderSpec(
        kind = "hashicorp",
        name = Some("prod"),
        prefix = Some("P_"),
        file = Some("f"),
        values = Some(Map("A" -> "1")),
        dir = Some("d"),
        addr = Some("https://a"),
        token = Some("t"),
        mount = Some("m"),
        kv = Some(1),
        kvjson = Some("\"two\""),
        vaultnamespace = Some("ns"),
        auth = Some(
          AuthSpec(
            method = "approle",
            mount = Some("am"),
            role = Some("r"),
            jwt = Some("j"),
            jwtfile = Some("jf"),
            roleid = Some("ri"),
            secretid = Some("si"),
          ),
        ),
        command = Some("c"),
        profile = Some("pr"),
        backend = Some("b"),
        reason = Some("re"),
        namespace = Some("n"),
        home = Some("h"),
        region = Some("eu"),
        keyid = Some("k"),
        secret = Some("s"),
        session = Some("se"),
        project = Some("pj"),
        vault = Some("v"),
        tenant = Some("tn"),
        clientid = Some("ci"),
        clientsecret = Some("cs"),
        loginaddr = Some("la"),
        imdsaddr = Some("ia"),
        metadataaddr = Some("ma"),
        apiversion = Some("7.4"),
        config = Some("cf"),
        environment = Some("dev"),
        path = Some("/p"),
        passphrase = Some("pp"),
        vaultkey = Some("vk"),
        iterations = Some(1000),
        create = Some(true),
        refuse = Some(refusing),
      )

      eq(full, specof(optionsof(full)), "the round trip")

      // Every field is set above, so nothing may be missing from the options
      // either - a field dropped from BOTH sides would round trip and still
      // be gone.
      //
      // Read off the CASE CLASS rather than written out as a count, because
      // a count cannot see the case the round trip cannot see either: a
      // field ADDED to ProviderSpec and wired into neither `optionsof` nor
      // `specof`. It is None on both sides of the round trip and it does not
      // change how many keys cross, so a literal 34 here stays true while
      // the field silently never reaches a provider.
      val useauth = full.auth.getOrElse(throw Failed("the spec under test has no auth"))

      eq(
        full.productElementNames.toList.sorted,
        optionsof(full).keys.sorted,
        "every ProviderSpec field crossed",
      )
      eq(
        useauth.productElementNames.toList.sorted,
        optionsof(full).at("auth").keys.sorted,
        "every AuthSpec field crossed",
      )

    // ------------------------------------------------- the boundary

    // The core does not reach a plugin: a class loader over voxgig/plugin and
    // the CORE JAR ALONE builds a chain of built-in kinds, and cannot even
    // name a plugin class. `make check-core` runs the whole of
    // test/CoreOnly.scala against that classpath; this is the assertion.
    testcase("the core imports no plugin"):
      Using.resource(loaderover(coreonly)): loader =>
        // The core loads, and its four built-in definitions with it.
        val builtins = toplevel(loader, "com.voxgig.sekreto.Providers$package", "BUILTINS")
        eq(4, count(builtins), "four built-ins, with no plugin jar in reach")

        val absent = (KINDFILES ++ List("Httpjson", "Child", "Sigv4")).map(_ + "$package")

        for name <- absent ++ List("Plugins") do
          val cls = "com.voxgig.sekreto.plugins." + name
          val found =
            try
              loader.loadClass(cls)
              true
            catch case _: ClassNotFoundException => false

          ok(s"$cls is not reachable from the core", !found)

      // ...and no entry IN the core jar so much as mentions one, nor a
      // socket, a cipher or a child process. A class file carries every type
      // it refers to as a UTF8 constant and scala 3 writes a `.tasty` beside
      // it, so the bytes are the record.
      //
      // BOTH SPELLINGS, and the dotted half is why. The constant pool holds a
      // resolved type with slashes, so the slash list covers every reference
      // the COMPILER resolved. A reference only REFLECTION would reach is a
      // Class.forName string literal, which is dotted - so the slash list
      // alone could not see that case at all.
      val banned = List(
        "com/voxgig/sekreto/plugins",
        "java/net/http",
        "java/net/Socket",
        "javax/crypto",
        "java/security/MessageDigest",
        "java/lang/ProcessBuilder",
        "com.voxgig.sekreto.plugins",
        "java.net.http",
        "java.net.Socket",
        "javax.crypto",
        "java.security.MessageDigest",
        "java.lang.ProcessBuilder",
      )

      var entries = 0
      Using.resource(ZipFile(jar("sekreto.jar"))): zip =>
        for entry <- zip.entries.asScala do
          if !entry.isDirectory then
            entries += 1
            val bytes = Using.resource(zip.getInputStream(entry))(_.readAllBytes)
            val text = String(bytes, StandardCharsets.ISO_8859_1)
            for pattern <- banned do ok(s"${entry.getName} reaches $pattern", !text.contains(pattern))

      ok("the core jar has entries to check", 0 < entries)

    // ...and one plugin loads only itself. Reaching for `hashicorp` must not
    // drag in the AWS signer and eight other vault clients - which is what a
    // full-set import in the plugins package would do, and what the python
    // port's package initializer used to do.
    testcase("one plugin loads only itself"):
      val recorder = Recorder(withplugins)

      Using.resource(recorder): loader =>
        // Read the top-level `val hashicorp` off its file's class, which is
        // what `import com.voxgig.sekreto.plugins.hashicorp` compiles to.
        val definition = toplevel(loader, "com.voxgig.sekreto.plugins.Hashicorp$package", "hashicorp")
        ok("the definition came back", null != definition)

      // EXACTLY ONE FILE, and the shared HTTP-JSON transport is not even
      // among them: the JVM resolves `Httpjson$package` at the first call
      // that needs it, which is a lookup, and a lookup is what the chain has
      // not done yet.
      eq(List("Hashicorp"), recorder.files(), "the kind files loaded")
      ok(
        s"no aws, doppler or infisical class was loaded: ${recorder.asked}",
        !recorder.asked.exists(name =>
          name.contains("Aws") || name.contains("Doppler") || name.contains("Infisical"),
        ),
      )

    // The full set is what pulls all ten in, and reaching for it is the
    // deliberate act of a CLI or a test harness rather than a side effect of
    // importing the library.
    testcase("the full set is loaded on demand"):
      val recorder = Recorder(withplugins)

      val loaded = Using.resource(recorder): loader =>
        count(toplevel(loader, "com.voxgig.sekreto.plugins.Plugins", "ALL"))

      eq(11, loaded, "the full set is eleven")
      eq(KINDFILES, recorder.files(), "reaching the full set loads every plugin file")

    // A store the system would not let the port reach could not answer, and
    // that is a failure however far above the file the refusal was. A store
    // under a plain file is absent, and so is one in a folder that is not
    // there.
    testcase("a store that cannot be reached fails"):
      val dir = Files.createTempDirectory("sekreto-scala-")
      val shut = dir.resolve("shut")

      def answer(kind: String, at: String): Option[String] =
        val first =
          if "file" == kind then ProviderSpec(kind = "file", dir = Some(at))
          else ProviderSpec(kind = "dotenv", file = Some(s"$at/.env"))
        val secrets = Sekreto(
          providers = List(
            first,
            ProviderSpec(kind = "memory", values = Some(Map("API_TOKEN" -> "weaker"))),
          ),
          docache = false,
        )

        try secrets.tryget("api.token")
        finally secrets.close()

      try
        Files.createDirectories(shut.resolve("inner"))
        Files.writeString(shut.resolve("inner/API_TOKEN"), "stronger\n")
        Files.writeString(shut.resolve("inner/.env"), "API_TOKEN=stronger\n")
        Files.createSymbolicLink(dir.resolve("loop"), Paths.get("loop"))
        Files.writeString(dir.resolve("plain"), "a file\n")

        for kind <- List("file", "dotenv") do
          eq(Some("stronger"), answer(kind, s"$dir/shut/inner"), s"$kind, in a folder that can be entered")

          for under <- List("/plain", "/plain/inner", "/absent", "/absent/inner") do
            eq(Some("weaker"), answer(kind, s"$dir$under"), s"$kind, in $under")

        // Root enters a folder of any mode, so only another user can ask this.
        Files.setPosixFilePermissions(shut, PosixFilePermissions.fromString("---------"))
        val closed =
          List("/loop", "/loop/inner") ++ (if Files.isExecutable(shut) then Nil else List("/shut/inner"))

        for
          under <- closed
          kind <- List("file", "dotenv")
        do
          val message = refusal(answer(kind, s"$dir$under"))

          ok(
            s"$kind, in $under: $message",
            message.startsWith(s"sekreto: $kind provider cannot read $dir$under/"),
          )
      finally
        Files.setPosixFilePermissions(shut, PosixFilePermissions.fromString("rwx------"))
        Using.resource(Files.walk(dir)): walk =>
          walk.iterator().asScala.toList.reverse.foreach(Files.delete)

    // No spec case reaches the JSON reader, so it is asked here. What
    // JSON.parse refuses is refused, alone and inside a store's answer.
    testcase("a number that is not JSON's is refused"):
      val refused = List(
        "+1", "01", "-01", "00", "1.", "-1.", ".5", "-.5", "+.5", "1.e2", "1e", "1e+", "-", "+",
        ".", "0x10", "[01]", "[1.]", "[.5]", "[+1]", "[1,]", "[-]", "{\"a\":01}",
        "{\"data\":{\"data\":{\"token\":01}}}", "NaN", "Infinity", "-Infinity",
      )
      val read = List(
        "0" -> 0.0, "-0" -> 0.0, "10" -> 10.0, "-1" -> -1.0, "0.5" -> 0.5, "-0.5" -> -0.5,
        "1e2" -> 100.0, "1E+2" -> 100.0, "1.5e-3" -> 0.0015, "0e0" -> 0.0,
      )

      for text <- refused do eq(None, Json.parse(text), text)

      for (text, want) <- read do eq(Some(Json.Num(want)), Json.parse(text), text)

      ok("[0,10,0.5]", Json.parse("[0,10,0.5]").exists(_.isInstanceOf[Json.Arr]))

    // Texts that JSON.parse refuses, and texts that it reads, each with what
    // it holds under `a`.
    testcase("a text is read as JSON.parse reads it"):
      val refused = List(
        "{\"a\":1} x", "{\"a\":1}{\"a\":2}", "{\"a\":1}}", "{\"a\":1},", "1 2", "[1]]", "truex",
        "nullx", "{\"a\":1 \"b\":2}", "[1 2]", "{\"a\":1]", "[1}", "{\"a\":1,}", "[1,]",
        "{,\"a\":1}", "[,1]", "{\"a\":1,,\"b\":2}", "[1,,2]", "{\"a\"}", "{\"a\" 1}", "{\"a\"=1}",
        "{\"a\":}", "{\"a\"::1}", "{a:1}", "{'a':1}", "'a'", "tru", "True", "undefined", "\"\\q\"",
        "\"\\'\"", "\"\\x41\"", "\"\\U0041\"", "\"\\0\"", "\"\\\n\"", "/* c */{\"a\":1}",
        "{\"a\":1/* c */}", "{\"a\":1}//c", "{\"a\":1//c\n}", "#c\n{\"a\":1}", "\"x\u0001y\"",
        "\"x\ty\"", "\"x\ny\"", "\"x\ry\"", "\"x\u001fy\"", "\"x\u0000y\"", "{\"x\ty\":1}", "[\f1]",
        "[\u000b1]", "[\u00001]", "[\u001c1]", "[\u00851]", "[\u00a01]", "[\u16801]", "[\u20001]",
        "[\u20281]", "[\u202f1]", "[\u205f1]", "[\u30001]", "\f1", "1\f", "1\u0000", "{\"a\":\"b",
        "{\"a\":\"b\"", "{\"a\":", "{\"a\"", "{\"a", "{", "[1", "[", "\"a", "\"a\\", "\"a\\u00", "",
        " ",
      )
      val read = List(
        " \t\r\n{ \"b\" : [ ] , \"c\" : [ 1 , 2 ] , \"a\" : \"x\" } \t\r\n" -> "x",
        "{\"b\":{},\"c\":null,\"d\":true,\"e\":false,\"f\":-0.5e+1,\"a\":\"x\"}" -> "x",
        "{\"a\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u20AC\"}" -> "\"\\/\b\f\n\r\tA\u00e9\u20ac",
        "{\"a\":\"\\\\q\"}" -> "\\q", "{\"a\":\"// \\\"/* \\\\\"}" -> "// \"/* \\",
        "{\"a\":\"\u007f\u0085\u2028\"}" -> "\u007f\u0085\u2028",
        "{\"a\":\"x\",\"a\":\"y\"}" -> "y",
        "{\"a\":\"x\",\"b\":1,\"a\":{\"a\":\"z\"},\"a\":\"y\"}" -> "y",
        "{\"\":\"x\",\"a\":\"y\"}" -> "y",
      )

      for text <- refused do eq(None, Json.parse(text), text)

      for (text, want) <- read do
        eq(Some(Json.Str(want)), Json.parse(text).flatMap(_.dig("a")), text)

    // A store's answer arrives before any trust check, so one without end
    // must not overflow the stack.
    testcase("nesting has a limit"):
      for
        (open, held, close) <- List(("[", "", "]"), ("{\"a\":", "1", "}"))
        depth <- List(1, 128, 129, 100000)
      do
        val text = open * depth + held + close * depth
        eq(128 >= depth, Json.parse(text).isDefined, s"$depth levels of $open")
        eq(None, Json.parse(open * depth), s"$depth levels cut off")

    testcase("an expiry is read as Number() reads it"):
      val nines = "9" * 1000
      val zeros = "0" * 1000
      val rows = EXPIRIES.map((label, text, lead) => (label, Json.Str(text): Json, lead)) ++ List(
        ("num-3600", Json.Num(3600.0), "3540"),
        ("num-1.5", Json.Num(1.5), "1"),
        ("num-1e30", Json.Num(1e30), "1e30"),
        ("num-0", Json.Num(0.0), "never"),
        ("num-neg", Json.Num(-5.0), "never"),
        ("num-inf", Json.Num(Double.PositiveInfinity), "never"),
        ("num-neginf", Json.Num(Double.NegativeInfinity), "never"),
        ("num-nan", Json.Num(Double.NaN), "never"),
        ("num-negzero", Json.Num(-0.0), "never"),
        ("num-max", Json.Num(Double.MaxValue), "1e30"),
        ("num-least", Json.Num(java.lang.Double.MIN_VALUE), "1"),
        ("num-long", Json.Num(Long.MaxValue.toDouble), "1e30"),
        ("num-past-long", Json.Num(9.3e18), "1e30"),
        ("num-long-ms", Json.Num(9.223372036854775e15), "1e30"),
        ("num-past-long-ms", Json.Num(9.3e15), "1e30"),
        ("num-int", Json.Num(Int.MaxValue.toDouble), "1e30"),
        ("a thousand digits", Json.Str(nines), "never"),
        ("a thousand digits below zero", Json.Str("-" + nines), "never"),
        ("a thousand hex digits", Json.Str("0x" + "f" * 1000), "never"),
        ("256 hex digits", Json.Str("0x" + "f" * 256), "never"),
        ("255 hex digits", Json.Str("0x" + "f" * 255), "1e30"),
        ("an exponent of a thousand digits", Json.Str("1e" + nines), "never"),
        ("an exponent of a thousand digits below zero", Json.Str("1e-" + nines), "never"),
        ("a thousand zeros after the point", Json.Str("0." + zeros + "36e1004"), "3540"),
        ("a thousand zeros before it", Json.Str("36" + zeros + "e-998"), "3540"),
        ("the largest double", Json.Str("1.7976931348623157e308"), "1e30"),
        ("past the largest double", Json.Str("1.7976931348623159e308"), "never"),
        ("the least double", Json.Str("4.9e-324"), "1"),
        ("below the least double", Json.Str("2e-324"), "never"),
        ("a lone surrogate", Json.Str("3600\ud800"), "never"),
      )

      val apart = rows
        .filterNot((_, value, lead) => agrees(lead, leadof(value)))
        .map((label, value, lead) => s"$label: $lead, not ${leadof(value)}")
      eq(List.empty[String], apart, "the rows apart from the canonical")

    // An escape is four hex digits: a sign, a space, an underscore or a
    // digit of another script is none.
    testcase("an escape is four hex digits"):
      val refused = List(
        "\"\\u+041\"", "\"\\u-041\"", "\"\\u 041\"", "\"\\u00_1\"", "\"\\u0x41\"", "\"\\u004\"",
        "\"\\u004\uff11\"", "\"\\u\u0660\u0660\u0664\u0661\"", "\"\\u004",
      )
      for text <- refused do eq(None, Json.parse(text), text)

      val read = Json.parse("\"\\u0041\\u0061\\u005A\\u00fc\\uAbCd\"")
      eq(Some(Json.Str("AaZ\u00fc\uabcd")), read, "hex in both cases")

    println(s"\n$passcount passed, $failcount failed")

    System.exit(if 0 == failcount then 0 else 1)
