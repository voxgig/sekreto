// RUN: make test-plugins
// RUN-SOME: ./test/bin/Debug/net8.0/sekretotest plugins
//
// THE PLUGIN SEAM, from both sides.
//
// Moving the provider kinds that open sockets and spawn processes out of
// the core made a consumer's PLUGIN LIST load-bearing: a kind nobody
// passed in is not in the catalog, and a chain naming it is refused. That
// is the intended behaviour, and it means a consumer can be broken
// without a single conformance check noticing - the conformance suite
// passes every plugin to every chain it builds, so it can never see a
// missing one. So the full set is pinned here: it holds every kind, every
// kind builds, and the CLI passes it.
//
// And from the other side: the core assembly must not be able to REACH a
// plugin. In csharp that is not a convention, it is the assembly
// reference graph, and the last three cases read it out of the compiled
// artifact.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using Voxgig.Plugin;
using Voxgig.Sekreto;
using Voxgig.Sekreto.Plugins;
using Json = Voxgig.Sekreto.Json;

internal static class Seam
{
    private static readonly string[] PLUGINS =
    {
        "awsparams", "awssecrets", "azuresecrets", "boru", "doppler", "gcpsecrets",
        "hashicorp", "infisical", "minivault", "onepassword", "secretspec",
    };

    // Every kind this library ships, built in or plugged in, in one sorted
    // list - which is also the order a chain of all of them reports.
    private static readonly string[] EVERY =
        new[] { "dotenv", "env", "file", "memory" }.Concat(PLUGINS).OrderBy(n => n, StringComparer.Ordinal).ToArray();

    // --- assertions -------------------------------------------------------

    private static void Eq(object got, object want, string what)
    {
        string gottext = Show(got);
        string wanttext = Show(want);

        if (gottext != wanttext)
        {
            throw new Exception(what + ":\n  got  " + gottext + "\n  want " + wanttext);
        }
    }

    private static string Show(object value)
    {
        if (value is IEnumerable<string> texts)
        {
            return "[" + string.Join(", ", texts) + "]";
        }

        if (value is IEnumerable<object> items)
        {
            return "[" + string.Join(", ", items.Select(Show)) + "]";
        }

        return null == value ? "<null>" : Convert.ToString(value);
    }

    private static void True(bool got, string what)
    {
        if (!got)
        {
            throw new Exception(what);
        }
    }

    private static Exception Caught(Action body, string what)
    {
        try
        {
            body();
        }
        catch (Exception err)
        {
            return err;
        }

        throw new Exception(what + ": nothing was thrown");
    }

    private static string Refused(Action body, string what)
    {
        Exception err = Caught(body, what);

        if (!(err is SekretoError))
        {
            throw new Exception(what + ": " + err.GetType().Name + " - " + err.Message);
        }

        return err.Message;
    }

    // --- helpers ----------------------------------------------------------

    private static Dictionary<string, object> Spec(params object[] pairs)
    {
        var out_ = new Dictionary<string, object>();

        for (int index = 0; index + 1 < pairs.Length; index += 2)
        {
            out_[Convert.ToString(pairs[index])] = pairs[index + 1];
        }

        return out_;
    }

    private static List<string> Names(IEnumerable<Definition> definitions)
    {
        return definitions.Select(d => d.Name).ToList();
    }

    private static string Here(params string[] parts)
    {
        string dir = Path.GetDirectoryName(typeof(Seam).Assembly.Location);

        for (int step = 0; step < 8 && null != dir; step++)
        {
            string cand = Path.Combine(new[] { dir }.Concat(parts).ToArray());

            if (File.Exists(cand))
            {
                return cand;
            }

            dir = Path.GetDirectoryName(dir);
        }

        throw new Exception("seam: file not found: " + string.Join("/", parts));
    }

    /// <summary>A provider kind a consumer wrote, not this library.</summary>
    private sealed class Shouty : IProvider
    {
        private readonly Dictionary<string, object> values;

        internal Shouty(Dictionary<string, object> values)
        {
            this.values = values ?? new Dictionary<string, object>();
        }

        public string Lookup(string name)
        {
            return values.TryGetValue(name.ToUpperInvariant(), out object found)
                ? Convert.ToString(found)
                : null;
        }

        public string Describe()
        {
            return "shouty";
        }
    }

    private sealed class Replaced : IProvider
    {
        public string Lookup(string name)
        {
            return "replaced";
        }

        public string Describe()
        {
            return "memory";
        }
    }

    // An expiry is read as the canonical's Number() reads it. Each row is a
    // text and the seconds from now to its renew time there: never, a count,
    // or 1e30 for a time past any process, which this port holds as never.
    private static readonly (string, string, string)[] EXPIRIES =
    {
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
    };

    // The reader is internal to the plugins' assembly.
    private static object Internal(string type, string method, object argument)
    {
        MethodInfo found = typeof(Hashicorp).Assembly
            .GetType("Voxgig.Sekreto.Plugins." + type)
            .GetMethod(method, BindingFlags.Static | BindingFlags.NonPublic);

        return found.Invoke(null, new[] { argument });
    }

    private static string LeadOf(object value)
    {
        DateTimeOffset at;
        try
        {
            at = (DateTimeOffset)Internal("Renew", "At", value);
        }
        catch (TargetInvocationException err)
        {
            return "raised " + err.InnerException.GetType().Name;
        }

        if (DateTimeOffset.MaxValue == at)
        {
            return "never";
        }

        double ahead = (at - DateTimeOffset.UtcNow).TotalSeconds;
        if (!(0 < ahead))
        {
            return "past";
        }

        return 1e9 <= ahead ? "1e30" : Math.Round(ahead).ToString(CultureInfo.InvariantCulture);
    }

    // --- the cases --------------------------------------------------------

    internal static List<KeyValuePair<string, Action>> Cases()
    {
        var cases = new List<KeyValuePair<string, Action>>();

        void Case(string name, Action body)
        {
            cases.Add(new KeyValuePair<string, Action>(name, body));
        }

        Case("the full set holds every kind", () =>
        {
            Eq(Names(SekretoPlugins.All()).OrderBy(n => n, StringComparer.Ordinal), PLUGINS,
                "SekretoPlugins.All()");
            Eq(Names(Providers.Builtins()), Providers.BuiltinKinds, "Providers.Builtins()");
            Eq(Providers.PluginKinds.OrderBy(n => n, StringComparer.Ordinal), PLUGINS,
                "Providers.PluginKinds");
        });

        // Naming a kind is not enough: a kind can be in the catalog and
        // still fail to build. Construction is what the CLI does before any
        // network.
        Case("every kind builds from a spec", () =>
        {
            var chain = new List<object>();

            foreach (string kind in EVERY)
            {
                // One spec that satisfies every kind's configuration
                // check. The vault's file is not opened here: its handle is
                // lazy, and nothing reaches a store until a lookup.
                chain.Add(Spec(
                    "kind", kind, "addr", "http://127.0.0.1:8200", "token", "t",
                    "dir", "/tmp", "file", "/tmp/.env", "values", new Dictionary<string, object>(),
                    "passphrase", "p"));
            }

            var secrets = new Sekreto(new SekretoOptions
            {
                Providers = chain, Plugins = SekretoPlugins.All(), Cache = false,
            });

            Eq(secrets.Stores(), EVERY, "stores");
            Eq(secrets.Host.List().Keys, EVERY, "host refs");
            Eq(secrets.Host.List().Values.Distinct(), new[] { "live" }, "host statuses");
        });

        // A spec's `values` arrives as whatever the application built,
        // and C# has many dictionaries. Each chain has a second store
        // behind the first, so values read as empty show as its answer.
        Case("a memory store takes any dictionary keyed by string", () =>
        {
            string Answer(object values)
            {
                var secrets = new Sekreto(new SekretoOptions
                {
                    Providers = new List<object>
                    {
                        Spec("kind", "memory", "values", values),
                        Spec("kind", "memory", "name", "second", "values", Spec("API_TOKEN", "second")),
                    },
                });

                return secrets.Get("api.token");
            }

            var typed = new Dictionary<string, string> { ["API_TOKEN"] = "typed" };

            Eq(Answer(Spec("API_TOKEN", "plain")), "plain", "Dictionary<string, object>");
            Eq(Answer(typed), "typed", "Dictionary<string, string>");
            Eq(Answer(new SortedDictionary<string, object> { ["API_TOKEN"] = "sorted" }), "sorted",
                "SortedDictionary<string, object>");
            Eq(Answer(new System.Collections.ObjectModel.ReadOnlyDictionary<string, string>(typed)), "typed",
                "ReadOnlyDictionary<string, string>");
            Eq(Answer(new System.Collections.Concurrent.ConcurrentDictionary<string, string>(typed)), "typed",
                "ConcurrentDictionary<string, string>");
            Eq(Answer(new System.Collections.Hashtable { ["API_TOKEN"] = "hashed" }), "hashed", "Hashtable");
            Eq(Answer(new Dictionary<string, int> { ["API_TOKEN"] = 5 }), "5", "Dictionary<string, int>");

            // What holds no value under the name is a miss, never an error,
            // as in the canonical port.
            Eq(Answer(null), "second", "no values");
            Eq(Answer(new Dictionary<string, string>()), "second", "an empty dictionary");
            Eq(Answer(new Dictionary<string, string> { ["API_TOKEN"] = null }), "second", "a null value");
            Eq(Answer(new Dictionary<int, string> { [1] = "one" }), "second", "keys that are not strings");
            Eq(Answer("API_TOKEN"), "second", "a string, by mistake");
            Eq(Answer(new List<object> { "API_TOKEN" }), "second", "a list, by mistake");

            // The dictionary is the application's own, read at each lookup.
            var later = new Dictionary<string, string>();
            var live = new Sekreto(new SekretoOptions
            {
                Providers = new List<object> { Spec("kind", "memory", "values", later) }, Cache = false,
            });

            Eq(live.TryGet("api.token"), null, "before the value is set");
            later["API_TOKEN"] = "later";
            Eq(live.TryGet("api.token"), "later", "after the value is set");
        });

        // What a secret holds after `tok-`, and the text that the canonical
        // port reads. A weaker store is behind each, so a text taken for an
        // absent one shows.
        Case("a text that is not UTF-8 is read as the canonical reads it", () =>
        {
            var texts = new (string, byte[], string)[]
            {
                ("good", new byte[] { 0xC3, 0xA9, 0xE2, 0x98, 0x83, 0xF0, 0x9F, 0x98, 0x80 }, "\u00e9\u2603\ud83d\ude00"),
                ("a lone FF", new byte[] { 0xFF }, "\ufffd"),
                ("a letter of Latin-1", new byte[] { 0xE9, 0x61 }, "\ufffda"),
                ("cut at its end", new byte[] { 0xE2, 0x98 }, "\ufffd"),
                ("cut in the middle", new byte[] { 0xE2, 0x98, 0x61 }, "\ufffda"),
                ("four bytes, cut at three", new byte[] { 0xF0, 0x9F, 0x98 }, "\ufffd"),
                ("overlong", new byte[] { 0xE0, 0x80, 0xAF }, "\ufffd\ufffd\ufffd"),
                ("a surrogate", new byte[] { 0xED, 0xA0, 0x80 }, "\ufffd\ufffd\ufffd"),
                ("past U+10FFFF", new byte[] { 0xF4, 0x90, 0x80, 0x80 }, "\ufffd\ufffd\ufffd\ufffd"),
            };

            DirectoryInfo dir = Directory.CreateTempSubdirectory("sekreto-text");
            try
            {
                string held = Path.Combine(dir.FullName, "API_TOKEN");
                string dotenv = Path.Combine(dir.FullName, ".env");
                string tool = Path.Combine(dir.FullName, "tool");
                File.WriteAllText(tool, "#!/bin/sh\ncat \"$(dirname \"$0\")/API_TOKEN\"\n");
                if (!OperatingSystem.IsWindows())
                {
                    File.SetUnixFileMode(tool, UnixFileMode.UserRead | UnixFileMode.UserExecute);
                }

                string Answer(Dictionary<string, object> spec) => new Sekreto(new SekretoOptions
                {
                    Plugins = SekretoPlugins.All(),
                    Providers = new List<object>
                    {
                        spec,
                        Spec("kind", "memory", "values", Spec("API_TOKEN", "weaker")),
                    },
                }).Get("api.token");

                foreach ((string label, byte[] raw, string text) in texts)
                {
                    byte[] token = "tok-"u8.ToArray().Concat(raw).ToArray();
                    File.WriteAllBytes(held, token);
                    // A byte order mark, and a comment that is not UTF-8,
                    // must not cost the file its key.
                    File.WriteAllBytes(dotenv, new byte[] { 0xEF, 0xBB, 0xBF }
                        .Concat("API_TOKEN="u8.ToArray()).Concat(token)
                        .Concat(new byte[] { 0x0A, 0x23, 0xE9 }).ToArray());

                    Eq(Answer(Spec("kind", "file", "dir", dir.FullName)), "tok-" + text, "file: " + label);
                    Eq(Answer(Spec("kind", "dotenv", "file", dotenv)), "tok-" + text, "dotenv: " + label);
                    if (!OperatingSystem.IsWindows())
                    {
                        Eq(Answer(Spec("kind", "boru", "command", tool)), "tok-" + text, "boru: " + label);
                        Eq(Answer(Spec("kind", "secretspec", "command", tool)), "tok-" + text, "secretspec: " + label);
                    }
                }

                // The first bytes of a text say nothing of its encoding.
                foreach ((byte[] raw, string text) in new (byte[], string)[]
                {
                    (new byte[] { 0xFF, 0xFE, 0x61, 0x00 }, "\ufffd\ufffda\0"),
                    (new byte[] { 0xFE, 0xFF, 0x00, 0x61 }, "\ufffd\ufffd\0a"),
                    (new byte[] { 0xEF, 0xBB, 0xBF, 0x61 }, "\ufeffa"),
                })
                {
                    File.WriteAllBytes(held, raw);
                    Eq(Answer(Spec("kind", "file", "dir", dir.FullName)), text, "file: a mark");
                    if (!OperatingSystem.IsWindows())
                    {
                        Eq(Answer(Spec("kind", "boru", "command", tool)), text, "boru: a mark");
                    }
                }
            }
            finally
            {
                dir.Delete(true);
            }
        });

        Case("the cli passes the full set", () =>
        {
            string source = File.ReadAllText(Here("cli", "Program.cs"));
            True(source.Contains("using Voxgig.Sekreto.Plugins;"), "the CLI names the plugin assembly");
            True(source.Contains("Plugins = SekretoPlugins.All(),"), "the CLI passes the full set");

            string project = File.ReadAllText(Here("cli", "SekretoCli.csproj"));
            True(project.Contains("../plugins/SekretoPlugins.csproj"), "the CLI references the plugin assembly");
        });

        // --- what a consumer sees -----------------------------------------

        Case("one plugin is enough for a chain that names only it", () =>
        {
            var secrets = new Sekreto(new SekretoOptions
            {
                Plugins = new List<Definition> { Hashicorp.Plugin },
                Providers = new List<object>
                {
                    Spec("kind", "memory", "values", Spec("API_TOKEN", "tok01")),
                    Spec("kind", "hashicorp", "name", "prod",
                         "addr", "https://vault.example.com", "token", "t"),
                },
            });

            Eq(secrets.Stores(), new[] { "memory", "prod" }, "stores");
            Eq(secrets.Sources(),
                new[] { "memory", "hashicorp:https://vault.example.com/secret" }, "sources");
            Eq(secrets.Get("api.token"), "tok01", "get");

            // The plugin host is what the chain is made of, and it reads
            // like the chain: the kind, or kind$store for a named store.
            Eq(secrets.Host.List().Keys, new[] { "hashicorp$prod", "memory" }, "host refs");
            Eq(secrets.Catalog.Names(),
                new[] { "dotenv", "env", "file", "hashicorp", "memory" }, "catalog");
        });

        Case("a kind that was not passed in is refused, naming the fix", () =>
        {
            Eq(Refused(() => new Sekreto(new SekretoOptions
            {
                Plugins = new List<Definition> { Hashicorp.Plugin },
                Providers = new List<object> { Spec("kind", "doppler", "token", "t") },
            }), "an unloaded plugin kind"),
                "sekreto: unknown provider kind: doppler"
                + " (available: dotenv, env, file, hashicorp, memory)"
                + " - doppler is a sekreto plugin, not built in: pass it in the plugins option",
                "the message names the fix");

            // A kind nobody ships is a typo, and gets no such hint.
            Eq(Refused(() => new Sekreto(new SekretoOptions
            {
                Providers = new List<object> { Spec("kind", "vualt") },
            }), "a kind nobody ships"),
                "sekreto: unknown provider kind: vualt (available: dotenv, env, file, memory)",
                "a typo gets no hint");
        });

        // Two providers MAY share a store name - a directed read walks both,
        // and the spec pins it - but an instance ref may not, so the second
        // gets a numbered tag from the host and keeps its store name.
        Case("a repeated store name keeps the store and numbers the instance", () =>
        {
            var secrets = new Sekreto(new SekretoOptions
            {
                Providers = new List<object>
                {
                    Spec("kind", "memory", "values", Spec()),
                    Spec("kind", "memory", "values", Spec("API_TOKEN", "second")),
                    Spec("kind", "memory", "name", "pair", "values", Spec()),
                    Spec("kind", "memory", "name", "pair", "values", Spec("API_TOKEN", "pair2")),
                },
            });

            Eq(secrets.Stores(), new[] { "memory", "pair" }, "stores");
            Eq(secrets.Host.List().Keys,
                new[] { "memory", "memory$1", "memory$2", "memory$pair" }, "host refs");
            Eq(secrets.GetFrom("memory", "api.token"), "second", "getfrom memory");
            Eq(secrets.GetFrom("pair", "api.token"), "pair2", "getfrom pair");
        });

        Case("a store name must be a valid tag", () =>
        {
            Eq(Refused(() => new Sekreto(new SekretoOptions
            {
                Providers = new List<object>
                {
                    Spec("kind", "memory", "name", "my store", "values", Spec()),
                },
            }), "a store name with a space"),
                "sekreto: invalid store name: my store", "the message");
        });

        // A provider that refuses its own configuration raises a
        // SekretoError from inside the plugin's define. The spec pins that
        // message byte for byte, so it must come back out of the host as
        // itself - not wrapped as plugin_define_failed, and not as a
        // PluginException.
        Case("a sekreto error raised in define comes back out as itself", () =>
        {
            Eq(Refused(() => new Sekreto(new SekretoOptions
            {
                Plugins = new List<Definition> { Hashicorp.Plugin },
                Providers = new List<object>
                {
                    Spec("kind", "hashicorp", "addr", "http://127.0.0.1:1", "token", "t", "kv", 3),
                },
            }), "a hashicorp kv version that does not exist"),
                "sekreto: hashicorp: unsupported kv version: 3", "the message, byte for byte");
        });

        // Options can hold a number that JSON has no text for. An infinite
        // kv is no version, and NaN is none given, as the address asked
        // shows.
        Case("an infinite kv is no version", () =>
        {
            const string UNSUPPORTED = "sekreto: hashicorp: unsupported kv version: ";
            var cases = new (object, string)[]
            {
                (double.PositiveInfinity, UNSUPPORTED + "Infinity"),
                (double.NegativeInfinity, UNSUPPORTED + "-Infinity"),
                (double.NaN, "asked http://127.0.0.1:1/v1/secret/data/api"),
                (float.PositiveInfinity, UNSUPPORTED + "Infinity"),
                (float.NegativeInfinity, UNSUPPORTED + "-Infinity"),
                (float.NaN, "asked http://127.0.0.1:1/v1/secret/data/api"),
            };

            foreach ((object held, string want) in cases)
            {
                Eq(Refused(() => new Sekreto(new SekretoOptions
                {
                    Plugins = new List<Definition> { Hashicorp.Plugin },
                    Providers = new List<object>
                    {
                        Spec("kind", "hashicorp", "addr", "http://127.0.0.1:1", "token", "t", "kv", held),
                    },
                    Refuse = (method, url) => new SekretoError("asked " + url),
                }).Get("api.token"), "a kv of " + held), want, "a kv of " + held);
            }
        });

        // ...and any other error is not sekreto's to rewrite: it surfaces as
        // the host reports it, naming the instance and the cause.
        Case("any other error raised in define is the host's report of it", () =>
        {
            Definition broken = Providers.ProviderPlugin("broken",
                spec => throw new InvalidOperationException("boom"));

            Exception err = Caught(() => new Sekreto(new SekretoOptions
            {
                Plugins = new List<Definition> { broken },
                Providers = new List<object> { Spec("kind", "broken") },
            }), "a definition that raises");

            Eq(Plugin.CodeOf(err), "plugin_define_failed", "the host's code");
            True(err.Message.Contains("boom"), "the cause survives: " + err.Message);
            True(!(err is SekretoError), "it is not rewritten as a SekretoError");
        });

        Case("a custom kind is one providerplugin call", () =>
        {
            Definition shouty = Providers.ProviderPlugin("shouty",
                spec => new Shouty(spec.GetValueOrDefault("values") as Dictionary<string, object>));

            var secrets = new Sekreto(new SekretoOptions
            {
                Plugins = new List<Definition> { shouty },
                Providers = new List<object>
                {
                    Spec("kind", "shouty", "values", Spec("API.TOKEN", "loud")),
                },
            });

            Eq(secrets.Get("api.token"), "loud", "get");
            Eq(secrets.Host.List().Keys, new[] { "shouty" }, "host refs");
        });

        // A plugin that names a built-in kind replaces it: that is how a
        // host substitutes an implementation, and never an accident,
        // because the four names are documented.
        Case("a plugin may replace a built-in kind", () =>
        {
            var secrets = new Sekreto(new SekretoOptions
            {
                Plugins = new List<Definition>
                {
                    Providers.ProviderPlugin("memory", spec => new Replaced()),
                },
                Providers = new List<object>
                {
                    Spec("kind", "memory", "values", Spec("API_TOKEN", "original")),
                },
            });

            Eq(secrets.Get("api.token"), "replaced", "the substitute answered");
        });

        Case("close tears the chain down and keeps redaction", () =>
        {
            var secrets = new Sekreto(new SekretoOptions
            {
                Providers = new List<object>
                {
                    Spec("kind", "memory", "values", Spec("API_TOKEN", "tok01")),
                },
            });

            Eq(secrets.Get("api.token"), "tok01", "get");

            secrets.Close();

            Eq(secrets.Host.List().Keys, new string[0], "host refs");
            Eq(secrets.Stores(), new string[0], "stores");
            Eq(secrets.TryGet("api.token"), null, "try");
            Eq(secrets.Redact("token=tok01"), "token=[redacted]", "redact");
        });

        // --- what the artifact says ---------------------------------------

        // THE CORE REFERENCES NO PLUGIN. A .NET assembly names every
        // assembly it references in its own metadata, and a type in an
        // assembly that is not named there cannot be resolved at run time -
        // so this is the linking boundary itself, read back, not a
        // convention anyone has to keep.
        Case("the core references no plugin", () =>
        {
            var refs = typeof(Sekreto).Assembly.GetReferencedAssemblies()
                .Select(a => a.Name).OrderBy(n => n, StringComparer.Ordinal).ToList();

            True(!refs.Contains("VoxgigSekretoPlugins"),
                "the core references the plugin assembly: " + Show(refs));

            // ...and none of the three platform assemblies only a plugin
            // needs. A socket, a signature and a child process, in that
            // order.
            foreach (string platform in new[]
            {
                "System.Net.Http", "System.Security.Cryptography", "System.Diagnostics.Process",
            })
            {
                True(!refs.Contains(platform),
                    "the core references " + platform + ": " + Show(refs));
            }

            // The reference points the other way, which is what makes the
            // absence structural: a reference back would be a build cycle.
            var back = typeof(Hashicorp).Assembly.GetReferencedAssemblies()
                .Select(a => a.Name).ToList();

            True(back.Contains("VoxgigSekreto"), "the plugins reference the core: " + Show(back));
        });

        // sigv4 moved with the aws plugin, and that is the sharpest
        // instance of the rule: THE CORE OF NO PORT IMPORTS A HASH
        // FUNCTION.
        Case("sigv4 lives with the aws plugin, not in the core", () =>
        {
            Eq(typeof(Sigv4).Assembly.GetName().Name, "VoxgigSekretoPlugins", "sigv4's assembly");
            Eq(typeof(Sekreto).Assembly.GetName().Name, "VoxgigSekreto", "the core's assembly");

            True(!Directory.EnumerateFiles(
                    Path.GetDirectoryName(Here("src", "Sekreto.csproj")), "*.cs")
                .Any(f => File.ReadAllText(f).Contains("System.Security.Cryptography")),
                "the core's source names a crypto namespace");
        });

        // The full set is built on demand: All() hands back a fresh list
        // every time, so a caller cannot mutate the catalog every other
        // caller will get. It is also the ONLY name that reaches all eleven -
        // a consumer that wants one takes one.
        Case("the full set is built on demand", () =>
        {
            List<Definition> first = SekretoPlugins.All();
            List<Definition> second = SekretoPlugins.All();

            True(!ReferenceEquals(first, second), "All() returns a shared list");
            Eq(first.Count, 11, "the full set");
            Eq(Names(first), Names(second), "the same definitions");

            Eq(Names(new List<Definition> { Hashicorp.Plugin }), new[] { "hashicorp" },
                "one plugin is one definition");
        });

        // Python refuses a MODULE handed in where a definition belongs.
        // csharp's type system refuses that at compile time - Plugins is a
        // List<Definition> and a namespace is not a value - so what is left
        // to check is the one non-definition the type does admit.
        Case("a non-definition passed as a plugin is refused", () =>
        {
            Exception err = Caught(() => new Sekreto(new SekretoOptions
            {
                Plugins = new List<Definition> { null },
                Providers = new List<object>(),
            }), "a null plugin");

            // A SEKRETO refusal, not the plugin library's. The message
            // names the fix, and it matches java and python byte for byte.
            Eq(err.GetType().Name, "SekretoError", "refused by sekreto, not the catalog");
            Eq(
                err.Message,
                "sekreto: not a plugin definition: null"
                + " - a plugin is what Support.ProviderPlugin(kind, make) returns",
                "the message names the fix");
        });

        // Texts that JSON.parse refuses, and texts that it reads, each with
        // what it holds under `a`.
        Case("a text is read as JSON.parse reads it", () =>
        {
            string[] refused =
            {
                "{\"a\":1} x", "{\"a\":1}{\"a\":2}", "{\"a\":1}}", "{\"a\":1},", "1 2", "[1]]",
                "truex", "nullx", "{\"a\":1 \"b\":2}", "[1 2]", "{\"a\":1]", "[1}", "{\"a\":1,}",
                "[1,]", "{,\"a\":1}", "[,1]", "{\"a\":1,,\"b\":2}", "[1,,2]", "{\"a\"}",
                "{\"a\" 1}", "{\"a\"=1}", "{\"a\":}", "{\"a\"::1}", "{a:1}", "{'a':1}", "'a'",
                "tru", "True", "undefined", "\"\\q\"", "\"\\'\"", "\"\\x41\"", "\"\\U0041\"",
                "\"\\0\"", "\"\\\n\"", "/* c */{\"a\":1}", "{\"a\":1/* c */}", "{\"a\":1}//c",
                "{\"a\":1//c\n}", "#c\n{\"a\":1}", "\"x\u0001y\"", "\"x\ty\"", "\"x\ny\"",
                "\"x\ry\"", "\"x\u001fy\"", "\"x\u0000y\"", "{\"x\ty\":1}", "[\f1]", "[\v1]",
                "[\u00001]", "[\u001c1]", "[\u00851]", "[\u00a01]", "[\u16801]", "[\u20001]",
                "[\u20281]", "[\u202f1]", "[\u205f1]", "[\u30001]", "\f1", "1\f", "1\u0000",
                "{\"a\":\"b", "{\"a\":\"b\"", "{\"a\":", "{\"a\"", "{\"a", "{", "[1", "[", "\"a",
                "\"a\\", "\"a\\u00", "", " ",
            };
            var read = new (string, string)[]
            {
                (" \t\r\n{ \"b\" : [ ] , \"c\" : [ 1 , 2 ] , \"a\" : \"x\" } \t\r\n", "x"),
                ("{\"b\":{},\"c\":null,\"d\":true,\"e\":false,\"f\":-0.5e+1,\"a\":\"x\"}", "x"),
                ("{\"a\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u20AC\"}", "\"\\/\b\f\n\r\tA\u00e9\u20ac"),
                ("{\"a\":\"\\\\q\"}", "\\q"), ("{\"a\":\"// \\\"/* \\\\\"}", "// \"/* \\"),
                ("{\"a\":\"\u007f\u0085\u2028\"}", "\u007f\u0085\u2028"),
                ("{\"a\":\"x\",\"a\":\"y\"}", "y"),
                ("{\"a\":\"x\",\"b\":1,\"a\":{\"a\":\"z\"},\"a\":\"y\"}", "y"),
                ("{\"\":\"x\",\"a\":\"y\"}", "y"),
            };

            foreach (string text in refused)
            {
                True(!Json.TryParse(text, out _), Json.Stringify(text) + " was read");
            }

            foreach ((string text, string want) in read)
            {
                True(Json.TryParse(text, out object held), Json.Stringify(text) + " was refused");
                Eq(((IDictionary<string, object>)held)["a"], want, Json.Stringify(text));
            }

            // JSON.parse reads these. A string here could hold them as well,
            // but the reader under this one does not.
            foreach (string text in new[] { "\"\\ud83d\"", "\"\\ude00\"", "{\"\\ud83d\":1}" })
            {
                True(!Json.TryParse(text, out _), text + " was read");
            }
        });

        Case("an expiry is read as Number() reads it", () =>
        {
            string nines = new string('9', 1000);
            string zeros = new string('0', 1000);
            var rows = EXPIRIES.Select(row => (row.Item1, (object)row.Item2, row.Item3)).ToList();
            rows.AddRange(new (string, object, string)[]
            {
                ("num-3600", 3600.0, "3540"), ("num-1.5", 1.5, "1"), ("num-1e30", 1e30, "1e30"),
                ("num-0", 0.0, "never"), ("num-neg", -5.0, "never"),
                ("num-inf", double.PositiveInfinity, "never"),
                ("num-neginf", double.NegativeInfinity, "never"),
                ("num-nan", double.NaN, "never"), ("num-negzero", -0.0, "never"),
                ("num-max", double.MaxValue, "1e30"), ("num-least", double.Epsilon, "1"),
                ("num-long", (double)long.MaxValue, "1e30"), ("num-past-long", 9.3e18, "1e30"),
                ("num-ulong", (double)ulong.MaxValue, "1e30"),
                ("num-century", 3153600000.0, "1e30"), ("num-past-century", 3153600001.0, "1e30"),
                ("num-whole", 3600, "3540"), ("num-whole-long", long.MaxValue, "1e30"),
                ("num-whole-least", long.MinValue, "never"),
                ("num-decimal", 3600.25m, "3540"), ("num-decimal-max", decimal.MaxValue, "1e30"),
                ("a thousand digits", nines, "never"),
                ("a thousand digits below zero", "-" + nines, "never"),
                ("a thousand hex digits", "0x" + new string('f', 1000), "never"),
                ("256 hex digits", "0x" + new string('f', 256), "never"),
                ("255 hex digits", "0x" + new string('f', 255), "1e30"),
                ("an exponent of a thousand digits", "1e" + nines, "never"),
                ("an exponent of a thousand digits below zero", "1e-" + nines, "never"),
                ("a thousand zeros after the point", "0." + zeros + "36e1004", "3540"),
                ("a thousand zeros before it", "36" + zeros + "e-998", "3540"),
                ("the largest double", "1.7976931348623157e308", "1e30"),
                ("past the largest double", "1.7976931348623159e308", "never"),
                ("the least double", "4.9e-324", "1"),
                ("below the least double", "2e-324", "never"),
                ("a lone surrogate", "3600\ud800", "never"),
            });

            var apart = new List<string>();
            foreach ((string label, object value, string wanted) in rows)
            {
                string got = LeadOf(value);
                if (wanted != got && !("1e30" == wanted && "never" == got))
                {
                    apart.Add(label + ": " + wanted + ", not " + got);
                }
            }

            Eq(apart, new List<string>(), "the rows apart from the canonical");
        });

        // The language has no whole number of any size that rounds as a
        // double does, so the port rounds a literal in another radix itself.
        Case("a literal in another radix is rounded once", () =>
        {
            var rows = new (string, long)[]
            {
                ("0x1fffffffffffff", 0x433fffffffffffff),
                ("0x20000000000001", 0x4340000000000000),
                ("0x20000000000003", 0x4340000000000002),
                ("0x3fffffffffffff", 0x4350000000000000),
                ("0x8000000000000400", 0x43e0000000000000),
                ("0x8000000000000401", 0x43e0000000000001),
                ("0x800000000000040000000000", 0x45e0000000000000),
                ("0x800000000000040000000001", 0x45e0000000000001),
                ("0o400000000000000001", 0x4340000000000000),
                ("0o400000000000000003", 0x4340000000000002),
                ("0x" + new string('f', 255), 0x7fb0000000000000),
                ("0x" + new string('f', 256), 0x7ff0000000000000),
                ("0x" + new string('0', 300) + "10", 0x4030000000000000),
                ("0xfffffffffffff8" + new string('0', 242), 0x7fefffffffffffff),
                ("0xfffffffffffffc" + new string('0', 242), 0x7ff0000000000000),
                ("0b" + new string('1', 1024), 0x7ff0000000000000),
            };
            foreach ((string text, long bits) in rows)
            {
                double read = (double)Internal("JsText", "Number", text);
                Eq(BitConverter.DoubleToInt64Bits(read).ToString("x"), bits.ToString("x"), text);
            }

            string[] refused =
            {
                "0x", "0x-1", "-0x10", "+0x10", "0x1g", "0b102", "0o8", "0x\uff11",
            };
            foreach (string text in refused)
            {
                double read = (double)Internal("JsText", "Number", text);
                True(double.IsNaN(read), text + " is a number");
            }
        });

        return cases;
    }
}
