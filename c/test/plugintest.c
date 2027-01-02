/* RUN: make seam
 * RUN-ONE: ./build/sekretoseam unknownkind
 *
 * THE PLUGIN SEAM, from both sides.
 *
 * Moving the provider kinds that open sockets and spawn processes out of
 * the core made a consumer's PLUGIN LIST load-bearing: a kind nobody
 * passed in is not in the catalog, and a chain naming it is refused. That
 * is the intended behaviour, and it means a consumer can be broken
 * without a single conformance check noticing - the conformance suite
 * hands every plugin to every chain it builds, so it can never see a
 * missing one. So the full set is pinned here: it holds every kind, every
 * kind builds, and the CLI passes it.
 *
 * The conformance suite CAN see a kind missing from the full set, because
 * `sources` and `stores` name all ten. The seam test for that is still
 * worth keeping - it fails faster and names the kind - but it is not
 * covering a blind spot. What the suite genuinely cannot see is the
 * CONSUMER's list: a CLI passing one plugin instead of ten leaves all
 * fourteen groups green and fails nine integration checks.
 *
 * The three cases at the foot read the BUILD, not the source: which
 * symbols the core archive needs from outside itself, and which each
 * plugin object needs. `make check-core` does the same read at link
 * level, with the negative controls; these are here so that a regression
 * fails the suite and not only that target.
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <float.h>
#include <locale.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* internal.h for the string helpers and the local-file read the two
 * source pins use. A test may reach for those; nothing shipped does. */
#include "internal.h"
#include "sekreto.h"
#include "sekretoplugins.h"
#include "support.h"

static sek_pool *POOL = NULL;
static const char *ONLY = NULL;
static int PASSCOUNT = 0;
static int FAILCOUNT = 0;
static const char *WHY = NULL;

/* ---- the harness --------------------------------------------------- */

/* A check answers a message on failure and NULL on success, so a case is
 * a function that returns the first thing that went wrong. No framework:
 * the conformance runner next door does the same. */
typedef const char *(*checkfn)(void);

static const char *same(const char *want, const char *got, const char *what) {
  if (NULL == got) {
    got = "(null)";
  }
  if (0 == strcmp(want, got)) {
    return NULL;
  }
  return sek_fmt(POOL, "%s: want %s, got %s", what, want, got);
}

static const char *truth(int held, const char *what) {
  return held ? NULL : sek_fmt(POOL, "%s", what);
}

/* A list of strings as one space-separated line, which is how every
 * comparison below reads. */
static const char *line(sek_list *list) {
  sek_buf out;
  size_t index;

  sek_buf_init(&out, POOL);
  for (index = 0; index < list->len; index++) {
    if (0 < index) {
      sek_buf_addch(&out, ' ');
    }
    sek_buf_add(&out, list->items[index]);
  }

  return out.data;
}

/* A plugin Value list of strings, the same way. */
static const char *vline(Value *list) {
  sek_buf out;
  size_t index;

  sek_buf_init(&out, POOL);
  for (index = 0; index < vlen(list); index++) {
    if (0 < index) {
      sek_buf_addch(&out, ' ');
    }
    sek_buf_add(&out, vasstr(vat(list, index)));
  }

  return out.data;
}

/* The host's instance list as `ref=status`, in sorted ref order - which is
 * the order host_list answers in. */
static const char *hostline(sek_sekreto *sek) {
  Value *list = host_list(sek_host(sek));
  const char **keys;
  size_t count = vkeys(list, &keys);
  sek_buf out;
  size_t index;

  sek_buf_init(&out, POOL);
  for (index = 0; index < count; index++) {
    if (0 < index) {
      sek_buf_addch(&out, ' ');
    }
    sek_buf_addfmt(&out, "%s=%s", keys[index], vasstr(vget(list, keys[index])));
  }

  return out.data;
}

/* ---- helpers ------------------------------------------------------- */

static sek_options *options(void) {
  sek_options *opts = (sek_options *)sek_alloc(POOL, sizeof(sek_options));
  memset(opts, 0, sizeof(*opts));
  opts->nocache = 1;
  return opts;
}

static sek_map *values1(const char *key, const char *value) {
  sek_map *out = sek_map_new(POOL);
  sek_map_set(out, key, value);
  return out;
}

/* The refusal a construction answers, or "" when it did not refuse. */
static const char *refusal(sek_options *opts) {
  sek_sekreto *secrets = NULL;
  sek_err err = sek_new(POOL, opts, &secrets);

  return NULL == err ? "" : err;
}

/* ---- the full set -------------------------------------------------- */

static const char *KINDS =
    "hashicorp boru awssecrets awsparams gcpsecrets azuresecrets onepassword "
    "doppler infisical secretspec minivault";

static const char *EVERY =
    "awsparams awssecrets azuresecrets boru doppler dotenv env file gcpsecrets "
    "hashicorp infisical memory minivault onepassword secretspec";

static const char *thefullsetholdseverykind(void) {
  Definition **all;
  size_t count = sek_allplugins(&all);
  Definition **builtins;
  size_t builtincount = sek_builtins(&builtins);
  sek_buf names;
  sek_buf shipped;
  size_t index;

  sek_buf_init(&names, POOL);
  for (index = 0; index < count; index++) {
    if (0 < index) {
      sek_buf_addch(&names, ' ');
    }
    sek_buf_add(&names, all[index]->name);
  }

  sek_buf_init(&shipped, POOL);
  for (index = 0; NULL != SEK_PLUGIN_KINDS[index]; index++) {
    if (0 < index) {
      sek_buf_addch(&shipped, ' ');
    }
    sek_buf_add(&shipped, SEK_PLUGIN_KINDS[index]);
  }

  WHY = same(KINDS, names.data, "sek_allplugins");
  if (NULL != WHY) {
    return WHY;
  }

  WHY = same(KINDS, shipped.data, "SEK_PLUGIN_KINDS");
  if (NULL != WHY) {
    return WHY;
  }

  /* ...and the four built-ins, in the order a catalog takes them. */
  sek_buf_init(&names, POOL);
  for (index = 0; index < builtincount; index++) {
    if (0 < index) {
      sek_buf_addch(&names, ' ');
    }
    sek_buf_add(&names, builtins[index]->name);
  }

  sek_buf_init(&shipped, POOL);
  for (index = 0; NULL != SEK_BUILTIN_KINDS[index]; index++) {
    if (0 < index) {
      sek_buf_addch(&shipped, ' ');
    }
    sek_buf_add(&shipped, SEK_BUILTIN_KINDS[index]);
  }

  WHY = same("env memory dotenv file", names.data, "sek_builtins");
  if (NULL != WHY) {
    return WHY;
  }

  return same("env memory dotenv file", shipped.data, "SEK_BUILTIN_KINDS");
}

/* Naming a kind is not enough: a kind can be in the catalog and still
 * fail to build. Construction is what the CLI does before any network. */
static const char *everykindbuildsfromaspec(void) {
  static const char *const ALL[] = {
      "awsparams", "awssecrets", "azuresecrets", "boru",       "doppler",
      "dotenv",    "env",        "file",         "gcpsecrets", "hashicorp",
      "infisical", "memory",     "minivault",    "onepassword", "secretspec",
      NULL};

  sek_options *opts = options();
  sek_spec *chain = (sek_spec *)sek_alloc(POOL, 15 * sizeof(sek_spec));
  sek_sekreto *secrets = NULL;
  sek_err err;
  size_t index;

  for (index = 0; NULL != ALL[index]; index++) {
    chain[index] = sek_spec_new(ALL[index]);
    chain[index].addr = "http://127.0.0.1:8200";
    chain[index].token = "t";
    chain[index].dir = "/tmp";
    chain[index].file = "/tmp/.env";
    chain[index].values = sek_map_new(POOL);
    /* minivault refuses a chain entry with no passphrase, at
     * construction. Nothing here reaches a file: every provider is lazy,
     * and this case only builds the chain. */
    chain[index].passphrase = "p";
  }

  opts->providers = chain;
  opts->count = 15;
  opts->plugincount = sek_allplugins(&opts->plugins);

  err = sek_new(POOL, opts, &secrets);
  if (NULL != err) {
    return err;
  }

  WHY = same(EVERY, line(sek_stores(secrets)), "stores");
  if (NULL != WHY) {
    return WHY;
  }

  {
    Value *list = host_list(sek_host(secrets));
    const char **refs;
    size_t count = vkeys(list, &refs);

    if (15 != count) {
      return sek_fmt(POOL, "host holds %d instances", (int)count);
    }

    for (index = 0; index < count; index++) {
      if (0 != strcmp("live", vasstr(vget(list, refs[index])))) {
        return sek_fmt(POOL, "%s is %s", refs[index], vasstr(vget(list, refs[index])));
      }
    }
  }

  return same(EVERY, vline(catalog_names(sek_catalog(secrets))), "catalog");
}

/* ---- what the conformance suite cannot see ------------------------- */

/* The whole of a file, for the two source pins below. */
static const char *slurp(const char *path) {
  int why = 0;
  char *text = sek_readfile(POOL, path, &why);

  return NULL == text ? "" : text;
}

static size_t occurrences(const char *hay, const char *needle) {
  size_t count = 0;
  const char *at = hay;

  for (;;) {
    const char *found = strstr(at, needle);
    if (NULL == found) {
      return count;
    }
    count++;
    at = found + strlen(needle);
  }
}

/* THE ONE THE SUITE IS BLIND TO. A CLI that passed one plugin instead of
 * ten would leave all fourteen conformance groups green and fail nine
 * integration checks, so the call site is pinned here - and pinned so
 * that a PREFIX does not satisfy it. The closing bracket and the
 * semicolon are part of the match, because `sek_allplugins(&p)` is a
 * prefix of a line that then throws nine of them away, and the count
 * pins are what stop a second assignment putting the number back to one. */
static const char *theclipassesthefullset(void) {
  const char *src = slurp("cli/cli.c");

  WHY = truth(NULL != strstr(src, "#include \"sekretoplugins.h\""),
              "the CLI does not include the plugins header");
  if (NULL != WHY) {
    return WHY;
  }

  WHY = truth(NULL != strstr(src, "\n  options.plugincount = sek_allplugins(&options.plugins);\n"),
              "the CLI does not pass the full set");
  if (NULL != WHY) {
    return WHY;
  }

  WHY = truth(1 == occurrences(src, "options.plugincount"),
              "the CLI assigns plugincount more than once");
  if (NULL != WHY) {
    return WHY;
  }

  return truth(1 == occurrences(src, "options.plugins"),
               "the CLI assigns options.plugins more than once");
}

/* A chain of built-ins works with NO plugin loaded at all, which is the
 * property the whole split exists to give a consumer. */
static const char *builtinsneednoplugin(void) {
  sek_options *opts = options();
  sek_spec chain[4];
  sek_sekreto *secrets = NULL;
  char *found = NULL;
  sek_err err;

  chain[0] = sek_spec_new("memory");
  chain[0].values = values1("API_TOKEN", "tok01");
  chain[1] = sek_spec_new("env");
  chain[2] = sek_spec_new("dotenv");
  chain[2].file = "/nonexistent-sekreto-test/.env";
  chain[3] = sek_spec_new("file");
  chain[3].dir = "/nonexistent-sekreto-test";

  opts->providers = chain;
  opts->count = 4;

  err = sek_new(POOL, opts, &secrets);
  if (NULL != err) {
    return err;
  }

  err = sek_get(secrets, "api.token", &found);
  if (NULL != err) {
    return err;
  }

  WHY = same("tok01", found, "get");
  if (NULL != WHY) {
    return WHY;
  }

  WHY = same("memory env dotenv file", line(sek_stores(secrets)), "stores");
  if (NULL != WHY) {
    return WHY;
  }

  WHY = same("dotenv env file memory", vline(catalog_names(sek_catalog(secrets))), "catalog");
  if (NULL != WHY) {
    return WHY;
  }

  return same("dotenv=live env=live file=live memory=live", hostline(secrets), "host");
}

static const char *onepluginisenough(void) {
  sek_options *opts = options();
  sek_spec chain[2];
  Definition *plugins[1];
  sek_sekreto *secrets = NULL;
  char *found = NULL;
  sek_err err;

  chain[0] = sek_spec_new("memory");
  chain[0].values = values1("API_TOKEN", "tok01");
  chain[1] = sek_spec_new("hashicorp");
  chain[1].name = "prod";
  chain[1].addr = "https://vault.example.com";
  chain[1].token = "t";

  plugins[0] = sek_plugin_hashicorp();

  opts->providers = chain;
  opts->count = 2;
  opts->plugins = plugins;
  opts->plugincount = 1;

  err = sek_new(POOL, opts, &secrets);
  if (NULL != err) {
    return err;
  }

  WHY = same("memory prod", line(sek_stores(secrets)), "stores");
  if (NULL != WHY) {
    return WHY;
  }

  WHY = same("memory hashicorp:https://vault.example.com/secret", line(sek_sources(secrets)),
             "sources");
  if (NULL != WHY) {
    return WHY;
  }

  err = sek_get(secrets, "api.token", &found);
  if (NULL != err) {
    return err;
  }

  WHY = same("tok01", found, "get");
  if (NULL != WHY) {
    return WHY;
  }

  /* The plugin host is what the chain is made of, and it reads like the
   * chain: the kind, or kind$store for a named store. */
  WHY = same("hashicorp$prod=live memory=live", hostline(secrets), "host");
  if (NULL != WHY) {
    return WHY;
  }

  return same("dotenv env file hashicorp memory", vline(catalog_names(sek_catalog(secrets))),
              "catalog");
}

static const char *akindthatwasnotpassedin(void) {
  sek_options *opts = options();
  sek_spec chain[1];
  Definition *plugins[1];

  chain[0] = sek_spec_new("doppler");
  chain[0].token = "t";
  plugins[0] = sek_plugin_hashicorp();

  opts->providers = chain;
  opts->count = 1;
  opts->plugins = plugins;
  opts->plugincount = 1;

  WHY = same("sekreto: unknown provider kind: doppler"
             " (available: dotenv, env, file, hashicorp, memory)"
             " - doppler is a sekreto plugin, not built in: pass it in the plugins option",
             refusal(opts), "the refusal");
  if (NULL != WHY) {
    return WHY;
  }

  /* A kind nobody ships is a typo, and gets no such hint. */
  opts = options();
  chain[0] = sek_spec_new("vualt");
  opts->providers = chain;
  opts->count = 1;

  return same("sekreto: unknown provider kind: vualt (available: dotenv, env, file, memory)",
              refusal(opts), "a typo");
}

/* Two providers MAY share a store name - a directed read walks both, and
 * the spec pins it - but an instance ref may not, so the second gets a
 * numbered tag from the host and keeps its store name. */
static const char *arepeatedstorename(void) {
  sek_options *opts = options();
  sek_spec chain[4];
  sek_sekreto *secrets = NULL;
  char *found = NULL;
  sek_err err;

  chain[0] = sek_spec_new("memory");
  chain[0].values = sek_map_new(POOL);
  chain[1] = sek_spec_new("memory");
  chain[1].values = values1("API_TOKEN", "second");
  chain[2] = sek_spec_new("memory");
  chain[2].name = "pair";
  chain[2].values = sek_map_new(POOL);
  chain[3] = sek_spec_new("memory");
  chain[3].name = "pair";
  chain[3].values = values1("API_TOKEN", "pair2");

  opts->providers = chain;
  opts->count = 4;

  err = sek_new(POOL, opts, &secrets);
  if (NULL != err) {
    return err;
  }

  WHY = same("memory pair", line(sek_stores(secrets)), "stores");
  if (NULL != WHY) {
    return WHY;
  }

  WHY = same("memory=live memory$1=live memory$2=live memory$pair=live", hostline(secrets),
             "host");
  if (NULL != WHY) {
    return WHY;
  }

  err = sek_getfrom(secrets, "memory", "api.token", &found);
  if (NULL != err) {
    return err;
  }
  WHY = same("second", found, "memory");
  if (NULL != WHY) {
    return WHY;
  }

  err = sek_getfrom(secrets, "pair", "api.token", &found);
  if (NULL != err) {
    return err;
  }

  return same("pair2", found, "pair");
}

static const char *astorenamemustbeatag(void) {
  sek_options *opts = options();
  sek_spec chain[1];

  chain[0] = sek_spec_new("memory");
  chain[0].name = "my store";
  chain[0].values = sek_map_new(POOL);

  opts->providers = chain;
  opts->count = 1;

  return same("sekreto: invalid store name: my store", refusal(opts), "the refusal");
}

/* A provider that refuses its own configuration answers a sek_err from
 * inside the plugin's `define`. The spec pins that message byte for byte,
 * so it must come back out of the host as itself - not wrapped as
 * plugin_define_failed, and not as a plugin error. */
static const char *asekretoerrorcomesbackout(void) {
  sek_options *opts = options();
  sek_spec chain[1];
  Definition *plugins[1];

  chain[0] = sek_spec_new("hashicorp");
  chain[0].addr = "http://127.0.0.1:1";
  chain[0].token = "t";
  chain[0].kv = 3;
  chain[0].haskv = 1;
  plugins[0] = sek_plugin_hashicorp();

  opts->providers = chain;
  opts->count = 1;
  opts->plugins = plugins;
  opts->plugincount = 1;

  return same("sekreto: hashicorp: unsupported kv version: 3", refusal(opts), "the refusal");
}

static sek_err asked(void *ctx, sek_pool *pool, const char *method, const char *url) {
  (void)ctx;
  (void)method;
  return sek_fmt(pool, "asked %s", url);
}

/* Options can hold a number that JSON has no text for. An infinite kv is
 * no version, and NaN is none given, as the address asked shows. */
static const char *aninfinitekvisnoversion(void) {
  const struct {
    double held;
    const char *wanted;
  } cases[] = {
      {HUGE_VAL, "sekreto: hashicorp: unsupported kv version: Infinity"},
      {-HUGE_VAL, "sekreto: hashicorp: unsupported kv version: -Infinity"},
      {NAN, "asked http://127.0.0.1:1/v1/secret/data/api"},
  };
  size_t index;

  for (index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
    sek_options *opts = options();
    sek_spec chain[1];
    Definition *plugins[1];
    sek_sekreto *secrets = NULL;
    Value *held;
    char *found = NULL;
    sek_err err;

    chain[0] = sek_spec_new("hashicorp");
    chain[0].addr = "http://127.0.0.1:1";
    chain[0].token = "t";
    held = sek_optionsof(&chain[0]);
    vset(held, "kv", vnum(cases[index].held));
    chain[0] = sek_specof(POOL, held);

    plugins[0] = sek_plugin_hashicorp();
    opts->providers = chain;
    opts->count = 1;
    opts->plugins = plugins;
    opts->plugincount = 1;
    opts->refuse.fn = asked;

    err = sek_new(POOL, opts, &secrets);
    if (NULL == err) {
      err = sek_get(secrets, "api.token", &found);
    }
    WHY = same(cases[index].wanted, NULL == err ? "" : err,
               sek_fmt(POOL, "kv: %f", cases[index].held));
    if (NULL != WHY) {
      return WHY;
    }
  }

  return NULL;
}

/* A document's kv reaches the store's check as it was written, by the
 * reader of a plugin's options and by `kvjson` alike. Read as an int on
 * the way, "two" passed for none given and 1.5 for version 1. */
static const char *adocumentskvisjudgedaswritten(void) {
  static const char *CASES[][2] = {
      {"1", ""},
      {"2", ""},
      {"1.0", ""},
      {"null", ""},
      {"0", ""},
      {"\"\"", ""},
      {"false", ""},
      {"3", "3"},
      {"1.5", "1.5"},
      {"\"two\"", "two"},
      {"\"1\"", "1"},
      {"true", "true"},
      {"-1", "-1"},
      {"4294967297", "4294967297"},
      {"[1]", "[1]"},
      {"{\"a\":1}", "{\"a\":1}"},
  };
  size_t index;

  for (index = 0; index < sizeof(CASES) / sizeof(CASES[0]); index++) {
    const char *wanted = '\0' == CASES[index][1][0]
                             ? ""
                             : sek_fmt(POOL, "sekreto: hashicorp: unsupported kv version: %s",
                                       CASES[index][1]);
    const char *parsefault = NULL;
    Value *document = vparse(
        sek_fmt(POOL, "{\"kind\":\"hashicorp\",\"addr\":\"http://127.0.0.1:1\",\"token\":\"t\",\"kv\":%s}",
                CASES[index][0]),
        &parsefault);
    sek_options *opts = options();
    sek_spec chain[1];
    Definition *plugins[1];

    if (NULL == document) {
      return sek_fmt(POOL, "%s: %s", CASES[index][0], parsefault);
    }

    plugins[0] = sek_plugin_hashicorp();
    opts->providers = chain;
    opts->count = 1;
    opts->plugins = plugins;
    opts->plugincount = 1;

    chain[0] = sek_specof(POOL, document);
    WHY = same(wanted, refusal(opts), sek_fmt(POOL, "a document's kv: %s", CASES[index][0]));
    if (NULL != WHY) {
      return WHY;
    }

    chain[0] = sek_spec_new("hashicorp");
    chain[0].addr = "http://127.0.0.1:1";
    chain[0].token = "t";
    chain[0].kvjson = CASES[index][0];
    WHY = same(wanted, refusal(opts), sek_fmt(POOL, "kvjson: %s", CASES[index][0]));
    if (NULL != WHY) {
      return WHY;
    }
  }

  return NULL;
}

/* ...and any other error is not sekreto's to rewrite: it surfaces as the
 * host reports it, naming the instance and the cause.
 *
 * sek_providerplugin cannot produce one - a `make` answers a sek_err and
 * nothing else - so the case is reachable only for a definition written
 * by hand, which is exactly the definition sekreto did not write.
 * `plugin_bare` is voxgig/plugin's C port's spelling of "an error with no
 * code of its own", which is the one the host wraps. */
static void boom_define(Inst *inst) {
  (void)inst;
  fail("plugin_bare", "boom", NULL);
}

static Definition BROKEN = {"broken", NULL, boom_define, NULL, NULL, NULL, NULL};

static const char *anyothererroristhehostsreport(void) {
  sek_options *opts = options();
  sek_spec chain[1];
  Definition *plugins[1];
  const char *got;

  chain[0] = sek_spec_new("broken");
  plugins[0] = &BROKEN;

  opts->providers = chain;
  opts->count = 1;
  opts->plugins = plugins;
  opts->plugincount = 1;

  got = refusal(opts);

  WHY = truth(NULL != strstr(got, "plugin_define_failed"),
              sek_fmt(POOL, "not the host's report: %s", got));
  if (NULL != WHY) {
    return WHY;
  }

  return truth(NULL != strstr(got, "boom"), sek_fmt(POOL, "the cause is not in %s", got));
}

/* A definition that is not a provider plugin at all - it loads, it
 * activates, it exports nothing - is refused by name. Python's twin of
 * this test passes a MODULE where a definition belongs; C has no modules,
 * and what remains checkable is a definition that is not one of ours. */
static Definition HOLLOW = {"hollow", NULL, NULL, NULL, NULL, NULL, NULL};

static const char *adefinitionthatisnotaproviderplugin(void) {
  sek_options *opts = options();
  sek_spec chain[1];
  Definition *plugins[1];

  chain[0] = sek_spec_new("hollow");
  plugins[0] = &HOLLOW;

  opts->providers = chain;
  opts->count = 1;
  opts->plugins = plugins;
  opts->plugincount = 1;

  return same("sekreto: plugin hollow exported no provider", refusal(opts), "the refusal");
}

/* A custom kind is one sek_providerplugin call. */
typedef struct {
  sek_pool *pool;
  sek_map *values;
} shoutydata;

static sek_err shouty_lookup(sek_provider *self, const char *name, char **out) {
  shoutydata *data = (shoutydata *)self->data;
  sek_buf key;
  size_t index;
  const char *found;

  *out = NULL;

  sek_buf_init(&key, data->pool);
  for (index = 0; '\0' != name[index]; index++) {
    sek_buf_addch(&key, sek_upper(name[index]));
  }

  found = sek_map_get(data->values, key.data);
  if (NULL != found) {
    *out = sek_strdup(data->pool, found);
  }

  return NULL;
}

static const char *shouty_describe(sek_provider *self) {
  (void)self;
  return "shouty";
}

static sek_err shouty_make(sek_pool *pool, const sek_spec *spec, sek_provider **out) {
  shoutydata *data;

  if (NULL == spec->values) {
    return sek_strdup(pool, "sekreto: shouty: no values");
  }

  data = (shoutydata *)sek_alloc(pool, sizeof(shoutydata));
  data->pool = pool;
  data->values = spec->values;

  *out = sek_provider_new(pool, shouty_lookup, shouty_describe, data);

  return NULL;
}

static sek_providerkind SHOUTY;

static const char *acustomkindisonecall(void) {
  sek_options *opts = options();
  sek_spec chain[1];
  Definition *plugins[1];
  sek_sekreto *secrets = NULL;
  char *found = NULL;
  sek_err err;

  plugins[0] = sek_providerplugin(&SHOUTY, "shouty", shouty_make);

  chain[0] = sek_spec_new("shouty");
  chain[0].values = values1("API.TOKEN", "loud");

  opts->providers = chain;
  opts->count = 1;
  opts->plugins = plugins;
  opts->plugincount = 1;

  err = sek_new(POOL, opts, &secrets);
  if (NULL != err) {
    return err;
  }

  err = sek_get(secrets, "api.token", &found);
  if (NULL != err) {
    return err;
  }

  WHY = same("loud", found, "get");
  if (NULL != WHY) {
    return WHY;
  }

  WHY = same("shouty=live", hostline(secrets), "host");
  if (NULL != WHY) {
    return WHY;
  }

  /* ...and a custom kind that refuses its own configuration comes back
   * out as itself, exactly as a shipped one does. */
  opts = options();
  chain[0] = sek_spec_new("shouty");
  opts->providers = chain;
  opts->count = 1;
  opts->plugins = plugins;
  opts->plugincount = 1;

  return same("sekreto: shouty: no values", refusal(opts), "the refusal");
}

/* A plugin that names a built-in kind replaces it: that is how a host
 * substitutes an implementation, and never an accident, because the four
 * names are documented. */
static sek_err replaced_lookup(sek_provider *self, const char *name, char **out) {
  (void)name;
  *out = sek_strdup(self->pool, "replaced");
  return NULL;
}

static const char *replaced_describe(sek_provider *self) {
  (void)self;
  return "memory";
}

static sek_err replaced_make(sek_pool *pool, const sek_spec *spec, sek_provider **out) {
  (void)spec;
  *out = sek_provider_new(pool, replaced_lookup, replaced_describe, NULL);
  return NULL;
}

static sek_providerkind REPLACED;

static const char *apluginmayreplaceabuiltin(void) {
  sek_options *opts = options();
  sek_spec chain[1];
  Definition *plugins[1];
  sek_sekreto *secrets = NULL;
  char *found = NULL;
  sek_err err;

  plugins[0] = sek_providerplugin(&REPLACED, "memory", replaced_make);

  chain[0] = sek_spec_new("memory");
  chain[0].values = values1("API_TOKEN", "original");

  opts->providers = chain;
  opts->count = 1;
  opts->plugins = plugins;
  opts->plugincount = 1;

  err = sek_new(POOL, opts, &secrets);
  if (NULL != err) {
    return err;
  }

  err = sek_get(secrets, "api.token", &found);
  if (NULL != err) {
    return err;
  }

  WHY = same("replaced", found, "get");
  if (NULL != WHY) {
    return WHY;
  }

  /* Still four kinds: it replaced one, it did not add one. */
  return same("dotenv env file memory", vline(catalog_names(sek_catalog(secrets))), "catalog");
}

/* A provider already built joins the chain as it is, under its own store
 * name, backed by no instance. */
static const char *aliveproviderjoinsthechain(void) {
  sek_options *opts = options();
  sek_spec chain[2];
  shoutydata *data = (shoutydata *)sek_alloc(POOL, sizeof(shoutydata));
  sek_sekreto *secrets = NULL;
  char *found = NULL;
  sek_err err;

  data->pool = POOL;
  data->values = values1("API.TOKEN", "loud");

  chain[0] = sek_spec_new(NULL);
  chain[0].provider = sek_provider_new(POOL, shouty_lookup, shouty_describe, data);
  chain[1] = sek_spec_new(NULL);
  chain[1].name = "quiet";
  chain[1].provider = sek_provider_new(POOL, shouty_lookup, shouty_describe, data);

  opts->providers = chain;
  opts->count = 2;

  err = sek_new(POOL, opts, &secrets);
  if (NULL != err) {
    return err;
  }

  WHY = same("shouty quiet", line(sek_stores(secrets)), "stores");
  if (NULL != WHY) {
    return WHY;
  }

  WHY = same("", hostline(secrets), "host");
  if (NULL != WHY) {
    return WHY;
  }

  err = sek_get(secrets, "api.token", &found);
  if (NULL != err) {
    return err;
  }

  return same("loud", found, "get");
}

static const char *closetearsthechaindown(void) {
  sek_options *opts = options();
  sek_spec chain[1];
  sek_sekreto *secrets = NULL;
  char *found = NULL;
  sek_err err;

  chain[0] = sek_spec_new("memory");
  chain[0].values = values1("API_TOKEN", "tok01");

  opts->providers = chain;
  opts->count = 1;

  err = sek_new(POOL, opts, &secrets);
  if (NULL != err) {
    return err;
  }

  err = sek_get(secrets, "api.token", &found);
  if (NULL != err) {
    return err;
  }

  err = sek_close(secrets);
  if (NULL != err) {
    return err;
  }

  WHY = same("", hostline(secrets), "host");
  if (NULL != WHY) {
    return WHY;
  }

  WHY = same("", line(sek_stores(secrets)), "stores");
  if (NULL != WHY) {
    return WHY;
  }

  err = sek_try(secrets, "api.token", &found);
  if (NULL != err) {
    return err;
  }

  WHY = truth(NULL == found, "still resolving after close");
  if (NULL != WHY) {
    return WHY;
  }

  return same("token=[redacted]", sek_redact_text(secrets, "token=tok01"), "redaction");
}

/* Every field of a spec survives the trip out to an instance's options
 * and back into the `define` that reads it. Thirty-one strings, a map, a
 * number and a nested map, and the conformance suite exercises eight of
 * them: a field written but never read is a store configured with a value
 * it never sees. */
static sek_spec ROUNDTRIP;
static const char *SEEN = NULL;

static sek_err echo_make(sek_pool *pool, const sek_spec *spec, sek_provider **out) {
  sek_buf got;
  sek_authspec *auth = spec->auth;

  (void)out;

  sek_buf_init(&got, pool);
  sek_buf_addfmt(&got, "%s|%s|%s|%s|%s|%s|%s|%s|%d", sek_orempty(spec->kind),
                 sek_orempty(spec->prefix), sek_orempty(spec->file), sek_orempty(spec->dir),
                 sek_orempty(spec->addr), sek_orempty(spec->token), sek_orempty(spec->mount),
                 sek_orempty(spec->vaultnamespace), spec->haskv ? spec->kv : -1);
  sek_buf_addfmt(&got, "|%s|%s|%s|%s|%s|%s", sek_orempty(spec->command),
                 sek_orempty(spec->profile), sek_orempty(spec->backend), sek_orempty(spec->reason),
                 sek_orempty(spec->namespace_), sek_orempty(spec->home));
  sek_buf_addfmt(&got, "|%s|%s|%s|%s", sek_orempty(spec->region), sek_orempty(spec->keyid),
                 sek_orempty(spec->secret), sek_orempty(spec->session));
  sek_buf_addfmt(&got, "|%s|%s|%s|%s|%s", sek_orempty(spec->project), sek_orempty(spec->vault),
                 sek_orempty(spec->tenant), sek_orempty(spec->clientid),
                 sek_orempty(spec->clientsecret));
  sek_buf_addfmt(&got, "|%s|%s|%s|%s", sek_orempty(spec->loginaddr), sek_orempty(spec->imdsaddr),
                 sek_orempty(spec->metadataaddr), sek_orempty(spec->apiversion));
  sek_buf_addfmt(&got, "|%s|%s|%s", sek_orempty(spec->config), sek_orempty(spec->environment),
                 sek_orempty(spec->path));
  sek_buf_addfmt(&got, "|%s|%s|%d|%d", sek_orempty(spec->passphrase), sek_orempty(spec->vaultkey),
                 spec->iterations, spec->create);
  sek_buf_addfmt(&got, "|%s", NULL == spec->values ? "-" : sek_map_get(spec->values, "K"));
  sek_buf_addfmt(&got, "|%s|%s|%s|%s|%s|%s|%s", NULL == auth ? "-" : sek_orempty(auth->method),
                 NULL == auth ? "-" : sek_orempty(auth->mount),
                 NULL == auth ? "-" : sek_orempty(auth->role),
                 NULL == auth ? "-" : sek_orempty(auth->jwt),
                 NULL == auth ? "-" : sek_orempty(auth->jwtfile),
                 NULL == auth ? "-" : sek_orempty(auth->roleid),
                 NULL == auth ? "-" : sek_orempty(auth->secretid));

  SEEN = sek_strdup(pool, got.data);

  return sek_strdup(pool, "echoed");
}

static sek_providerkind ECHO;

static const char *everyspecfieldsurvives(void) {
  sek_options *opts = options();
  sek_authspec auth;
  Definition *plugins[1];

  memset(&auth, 0, sizeof(auth));
  auth.method = "kubernetes";
  auth.mount = "authmount";
  auth.role = "therole";
  auth.jwt = "thejwt";
  auth.jwtfile = "thejwtfile";
  auth.roleid = "theroleid";
  auth.secretid = "thesecretid";

  ROUNDTRIP = sek_spec_new("echo");
  ROUNDTRIP.prefix = "PRE_";
  ROUNDTRIP.file = "afile";
  ROUNDTRIP.dir = "adir";
  ROUNDTRIP.addr = "anaddr";
  ROUNDTRIP.token = "atoken";
  ROUNDTRIP.mount = "amount";
  ROUNDTRIP.vaultnamespace = "ans";
  ROUNDTRIP.kv = 1;
  ROUNDTRIP.haskv = 1;
  ROUNDTRIP.command = "acommand";
  ROUNDTRIP.profile = "aprofile";
  ROUNDTRIP.backend = "abackend";
  ROUNDTRIP.reason = "areason";
  ROUNDTRIP.namespace_ = "anamespace";
  ROUNDTRIP.home = "ahome";
  ROUNDTRIP.region = "aregion";
  ROUNDTRIP.keyid = "akeyid";
  ROUNDTRIP.secret = "asecret";
  ROUNDTRIP.session = "asession";
  ROUNDTRIP.project = "aproject";
  ROUNDTRIP.vault = "avault";
  ROUNDTRIP.tenant = "atenant";
  ROUNDTRIP.clientid = "aclientid";
  ROUNDTRIP.clientsecret = "aclientsecret";
  ROUNDTRIP.loginaddr = "aloginaddr";
  ROUNDTRIP.imdsaddr = "animdsaddr";
  ROUNDTRIP.metadataaddr = "ametadataaddr";
  ROUNDTRIP.apiversion = "anapiversion";
  ROUNDTRIP.config = "aconfig";
  ROUNDTRIP.environment = "anenvironment";
  ROUNDTRIP.path = "apath";
  ROUNDTRIP.passphrase = "apassphrase";
  ROUNDTRIP.vaultkey = "avaultkey";
  ROUNDTRIP.iterations = 7;
  ROUNDTRIP.create = 1;
  ROUNDTRIP.values = values1("K", "V");
  ROUNDTRIP.auth = &auth;

  plugins[0] = sek_providerplugin(&ECHO, "echo", echo_make);

  opts->providers = &ROUNDTRIP;
  opts->count = 1;
  opts->plugins = plugins;
  opts->plugincount = 1;

  SEEN = NULL;
  WHY = same("echoed", refusal(opts), "the echo");
  if (NULL != WHY) {
    return WHY;
  }

  return same("echo|PRE_|afile|adir|anaddr|atoken|amount|ans|1"
              "|acommand|aprofile|abackend|areason|anamespace|ahome"
              "|aregion|akeyid|asecret|asession"
              "|aproject|avault|atenant|aclientid|aclientsecret"
              "|aloginaddr|animdsaddr|ametadataaddr|anapiversion"
              "|aconfig|anenvironment|apath"
              "|apassphrase|avaultkey|7|1"
              "|V"
              "|kubernetes|authmount|therole|thejwt|thejwtfile|theroleid|thesecretid",
              SEEN, "the round trip");
}

/* ---- what the build says ------------------------------------------- */

/* The undefined symbols of an archive or an object, one exact name per
 * line, with the `file.o:` header lines `nm -u` prints for an archive
 * dropped. */
static const char *needs(const char *path) {
  FILE *pipe = popen(sek_fmt(POOL, "nm -u %s 2>/dev/null | sed -n 's/^ *U //p' | sort -u", path),
                     "r");
  sek_buf out;
  char chunk[512];

  if (NULL == pipe) {
    return "";
  }

  sek_buf_init(&out, POOL);
  sek_buf_addch(&out, '\n');
  while (NULL != fgets(chunk, (int)sizeof(chunk), pipe)) {
    sek_buf_add(&out, chunk);
  }
  pclose(pipe);

  return out.data;
}

/* An EXACT name, never a substring: `connect` is a substring of
 * `disconnect`, and a substring test on a symbol table is what let a real
 * socket hide in another port's audit. */
static int wants(const char *list, const char *name) {
  return sek_contains(list, sek_fmt(POOL, "\n%s\n", name));
}

/* THE CORE ARCHIVE NEEDS NO PLUGIN, read off the artifact rather than
 * asserted. A static archive records every symbol it needs from outside
 * itself; the core's list holds no socket, no child process, no digest
 * and nothing defined under plugins/.
 *
 * `make check-core` does the same read at LINK level, with the negative
 * controls and the per-plugin links. This is here so that a regression
 * fails the suite and not only that target. */
static const char *thecorearchiveneedsnoplugin(void) {
  static const char *const FORBIDDEN[] = {
      "socket",       "connect",      "bind",        "listen",      "accept",
      "getaddrinfo",  "poll",         "select",      "fork",        "vfork",
      "posix_spawn",  "execv",        "execve",      "execvp",      "popen",
      "system",       "waitpid",      "pipe",        "dlopen",      "dlsym",
      "SSL_new",      "SSL_connect",  "d2i_X509",    "HMAC",        "SHA256",
      "sek_http",     "sek_fetch",    "sek_fetchjson", "sek_sha256", "sek_hmac_sha256",
      "sek_sha256hex", "sek_hex",     "sek_sigv4",   "sek_uriescape", "sek_unbase64",
      "sek_runcmd",   "sek_nowms",    "sek_renewtime", "sek_awsnow",
      "sek_textnumber", "sek_pastspace",
      "sek_tls_open", "sek_tls_read", "sek_tls_write", "sek_tls_close", "sek_tls_available",
      "sek_allplugins", "sek_plugin_hashicorp", "sek_plugin_doppler", NULL};

  const char *core = needs("build/libsekreto.a");
  size_t index;

  /* THE CONTROL, first. The core needs libc for memory and strings, so a
   * list with none of these in it is a list that was not read - and an
   * empty intersection below would then mean nothing at all. */
  WHY = truth(wants(core, "memcpy") || wants(core, "malloc") || wants(core, "calloc") ||
                  wants(core, "free") || wants(core, "strlen"),
              "no libc name came out of nm - the symbol read has no teeth");
  if (NULL != WHY) {
    return WHY;
  }

  for (index = 0; NULL != FORBIDDEN[index]; index++) {
    if (wants(core, FORBIDDEN[index])) {
      return sek_fmt(POOL, "the core archive needs %s", FORBIDDEN[index]);
    }
  }

  /* ...and the same read of the plugins archive DOES find a socket, which
   * is what makes the half above a measurement and not a tautology. */
  return truth(wants(needs("build/libsekretoplugins.a"), "socket"),
               "the plugins archive needs no socket - the read is wrong");
}

/* ONE PLUGIN NEEDS ONLY ITSELF. A C source file has no import list to
 * read, so the object it compiles to is what says which of its neighbours
 * it reaches: hashicorp needs the transport under it and no other kind,
 * no digest and no child process. */
static const char *onepluginneedsonlyitself(void) {
  const char *hashicorp = needs("build/pobj/hashicorp.o");
  /* EVERY ENTRY POINT OF THE OBJECT, not one name per object. An object is
   * pulled into a link by whichever of its symbols is referenced, so
   * forbidding `sek_sha256` alone let `sek_sha256hex` - the spelling a
   * store would actually reach for - bring SHA-256 in with this case
   * green. `make check-core` caught it, because it reads the linked
   * binary; this reads an object's undefined list, so the list has to be
   * complete. */
  static const char *const OTHERS[] = {
      "sek_plugin_boru",     "sek_plugin_awssecrets",   "sek_plugin_awsparams",
      "sek_plugin_doppler",  "sek_plugin_gcpsecrets",   "sek_plugin_azuresecrets",
      "sek_plugin_onepassword", "sek_plugin_infisical", "sek_plugin_secretspec",
      "sek_plugin_minivault",
      "sek_sigv4",           "sek_sha256",              "sek_hmac_sha256",
      "sek_sha256hex",       "sek_hex",                 "sek_runcmd",
      NULL};
  size_t index;

  WHY = truth(wants(hashicorp, "sek_fetchjson"),
              "the hashicorp object needs no transport - the read is wrong");
  if (NULL != WHY) {
    return WHY;
  }

  for (index = 0; NULL != OTHERS[index]; index++) {
    if (wants(hashicorp, OTHERS[index])) {
      return sek_fmt(POOL, "the hashicorp object needs %s", OTHERS[index]);
    }
  }

  /* The negative control: aws IS the kind that signs, so its object must
   * need the signer. Without this the loop above proves nothing. */
  return truth(wants(needs("build/pobj/aws.o"), "sek_sigv4"),
               "the aws object needs no signer - the read has no teeth");
}

/* THE FULL SET IS ONE OBJECT, and it is the only one that names all ten.
 * That is what makes `sek_allplugins` the fat choice and a per-kind link
 * the lean one: an object that does not reference this file pulls in no
 * plugin it did not name. */
static const char *thefullsetisoneobject(void) {
  const char *all = needs("build/pobj/all.o");
  size_t index;

  for (index = 0; NULL != SEK_PLUGIN_KINDS[index]; index++) {
    const char *symbol = sek_fmt(POOL, "sek_plugin_%s", SEK_PLUGIN_KINDS[index]);
    if (!wants(all, symbol)) {
      return sek_fmt(POOL, "all.o does not name %s", symbol);
    }
  }

  /* ...and no other plugin object names another kind's definition, which
   * the case above checked for hashicorp and this one for the rest. */
  for (index = 0; NULL != SEK_PLUGIN_KINDS[index]; index++) {
    const char *file =
        sek_fmt(POOL, "build/pobj/%s.o",
                sek_has_prefix(SEK_PLUGIN_KINDS[index], "aws") ? "aws" : SEK_PLUGIN_KINDS[index]);
    const char *object = needs(file);
    size_t other;

    for (other = 0; NULL != SEK_PLUGIN_KINDS[other]; other++) {
      const char *symbol = sek_fmt(POOL, "sek_plugin_%s", SEK_PLUGIN_KINDS[other]);
      if (wants(object, symbol)) {
        return sek_fmt(POOL, "%s names %s", file, symbol);
      }
    }
  }

  return NULL;
}

/* ---- the JSON reader ----------------------------------------------- */

/* No spec case reaches the reader, so it is asked here. */
static const char *asurrogatepairisonecharacter(void) {
  static const char *CASES[][2] = {
      {"\\ud83d\\ude00", "\xF0\x9F\x98\x80"},
      {"\\ud83d", "\xEF\xBF\xBD"},
      {"\\ude00", "\xEF\xBF\xBD"},
      {"\\ud83d\\n", "\xEF\xBF\xBD\n"},
      {"\\ud83d\\u0041", "\xEF\xBF\xBD" "A"},
      {"\\ud83dA", "\xEF\xBF\xBD" "A"},
      {"\\ud83d\\ud83d\\ude00", "\xEF\xBF\xBD\xF0\x9F\x98\x80"},
  };
  size_t index;

  for (index = 0; index < sizeof(CASES) / sizeof(CASES[0]); index++) {
    sek_json *read = sek_json_parse(POOL, sek_fmt(POOL, "\"%s\"", CASES[index][0]));

    WHY = same(CASES[index][1], sek_json_asstr(read), CASES[index][0]);
    if (NULL != WHY) {
      return WHY;
    }
  }

  return truth(NULL == sek_json_parse(POOL, "\"\\ud83d\\u00\""),
               "a cut-off escape after a high half was read");
}

/* ---- numbers and the locale ---------------------------------------- */

/* The second run of this suite is in a locale with a decimal comma, and
 * names the point it set, so a locale that did not load fails here. */
static const char *thelocaleistheoneasked(void) {
  const char *asked = getenv("SEKRETO_DECIMAL_POINT");

  if (NULL == asked) {
    return NULL;
  }

  return same(asked, localeconv()->decimal_point, "the decimal point");
}

/* A store's numbers are JSON's, whatever decimal point the locale has. */
static const char *anumberisjsonsinanylocale(void) {
  static const struct {
    double val;
    const char *text;
  } WRITTEN[] = {
      {0.1, "0.1"},
      {1.5, "1.5"},
      {-2.25, "-2.25"},
      {0.1 + 0.2, "0.30000000000000004"},
      {123456.789, "123456.789"},
      {0.000001, "0.000001"},
      {1e-7, "1e-7"},
      {1.5e-10, "1.5e-10"},
      {1e21, "1e+21"},
      {123456789012345680000.0, "123456789012345680000"},
      {9007199254740993.0, "9007199254740992"},
      {5e-324, "5e-324"},
      {1.7976931348623157e308, "1.7976931348623157e+308"},
      {7.120236347223045e-307, "7.120236347223045e-307"},
      {3600.0, "3600"},
      {-0.0, "0"},
  };
  static const char *READ[][2] = {
      {"{\"a\":1.5}", "{\"a\":1.5}"},
      {"[1e2,-2.25,0.1]", "[100,-2.25,0.1]"},
      {"{\"ttl\":3600}", "{\"ttl\":3600}"},
      {"[1,5]", "[1,5]"},
  };
  static const char *REFUSED[] = {"[1-2]", "[1.2.3]", "[1e]", "[--1]"};
  long long whole;
  long long half;
  size_t index;

  for (index = 0; index < sizeof(WRITTEN) / sizeof(WRITTEN[0]); index++) {
    WHY = same(WRITTEN[index].text, sek_numstr(POOL, WRITTEN[index].val), "written");
    if (NULL != WHY) {
      return WHY;
    }
  }

  for (index = 0; index < sizeof(READ) / sizeof(READ[0]); index++) {
    sek_json *read = sek_json_parse(POOL, READ[index][0]);

    WHY = NULL == read ? sek_fmt(POOL, "%s was refused", READ[index][0])
                       : same(READ[index][1], sek_json_stringify(POOL, read), READ[index][0]);
    if (NULL != WHY) {
      return WHY;
    }
  }

  for (index = 0; index < sizeof(REFUSED) / sizeof(REFUSED[0]); index++) {
    if (NULL != sek_json_parse(POOL, REFUSED[index])) {
      return sek_fmt(POOL, "%s was read", REFUSED[index]);
    }
  }

  /* An expiry that arrives as text is a number as well. */
  whole = sek_renewtime(sek_json_str(POOL, "61"));
  half = sek_renewtime(sek_json_str(POOL, "61.5"));

  return truth(500 <= half - whole, "an expiry of 61.5 seconds was read as 61");
}

/* A document's `iterations` is none given, a count a stretch runs, or
 * -1, which the vault refuses. */
static const char *adocumentsroundcountisacountornone(void) {
  static const struct {
    const char *value;
    int want;
  } CASES[] = {
      {"null", 0},        {"0", 0},          {"\"\"", 0},       {"false", 0},
      {"1", 1},           {"1000", 1000},    {"1000.0", 1000},  {"2147483647", 2147483647},
      {"1.5", -1},        {"\"5\"", -1},     {"\"five\"", -1},  {"true", -1},
      {"[1000]", -1},     {"{\"a\":1}", -1}, {"-1", -1},        {"2147483648", -1},
      {"4294967297", -1}, {"1e21", -1},
  };
  const char *parsefault = NULL;
  Value *bare = vparse("{\"kind\":\"minivault\"}", &parsefault);
  size_t index;

  if (NULL == bare || 0 != sek_specof(POOL, bare).iterations) {
    return "iterations absent: want 0";
  }

  for (index = 0; index < sizeof(CASES) / sizeof(CASES[0]); index++) {
    Value *document = vparse(
        sek_fmt(POOL, "{\"kind\":\"minivault\",\"iterations\":%s}", CASES[index].value),
        &parsefault);
    int got;

    if (NULL == document) {
      return sek_fmt(POOL, "%s: %s", CASES[index].value, parsefault);
    }

    got = sek_specof(POOL, document).iterations;
    if (CASES[index].want != got) {
      return sek_fmt(POOL, "iterations %s: want %d got %d", CASES[index].value, CASES[index].want,
                     got);
    }
  }

  return NULL;
}

/* A text expiry is a lifetime only when the whole of it is a number, as
 * the canonical's Number() reads it: "3600abc" is none. */
static const char *atextexpiryisawholenumberornone(void) {
  static const struct {
    const char *text;
    long long seconds;
  } CASES[] = {
      {"3600", 3540},    {" 3600 ", 3540},    {"3600\n", 3540}, {"+3600", 3540}, {"1e3", 940},
      {"3600.", 3540},   {".5e4", 4940},      {"5.e3", 4940},
      {"3600abc", 0},    {"3600 seconds", 0}, {"36 00", 0},     {"1_000", 0},    {"12e", 0},
      {"", 0},           {" ", 0},            {"abc", 0},       {"-5", 0},
  };
  size_t index;

  for (index = 0; index < sizeof(CASES) / sizeof(CASES[0]); index++) {
    long long at = sek_renewtime(sek_json_str(POOL, CASES[index].text));
    long long got = SEK_NEVER == at ? 0 : (at - sek_nowms() + 500) / 1000;

    if (CASES[index].seconds != got) {
      return sek_fmt(POOL, "an expiry of \"%s\": wanted %lld s (0 is never), got %lld s", CASES[index].text,
                     CASES[index].seconds, got);
    }
  }

  return NULL;
}

/* The seconds from now to a renew time: never, past, a count, or 1e30 for
 * a time past any process. */
static const char *leadof(const sek_json *value) {
  long long at = sek_renewtime(value);
  long long now = sek_nowms();

  if (SEK_NEVER == at) {
    return "never";
  }
  if (at <= now) {
    return "past";
  }

  return 1000000000000ll <= at - now ? "1e30" : sek_fmt(POOL, "%lld", (at - now + 500) / 1000);
}

/* One row of a table, added to `apart` where the port parts from the
 * canonical. A clock of whole milliseconds holds 1e30 as never. */
static const char *rowapart(const char *apart, const char *label, const sek_json *value,
                            const char *wanted) {
  const char *got = leadof(value);

  if (0 == strcmp(wanted, got) || (0 == strcmp("1e30", wanted) && 0 == strcmp("never", got))) {
    return apart;
  }

  return sek_fmt(POOL, "%s%s%s: %s, not %s", apart, '\0' == *apart ? "" : "\n       ", label,
                 wanted, got);
}

static const char *many(const char *before, char ch, int count, const char *after) {
  char *run = (char *)malloc((size_t)count + 1);
  const char *text;

  if (NULL == run) {
    return before;
  }

  memset(run, ch, (size_t)count);
  run[count] = '\0';
  text = sek_fmt(POOL, "%s%s%s", before, run, after);
  free(run);

  return text;
}

/* An expiry is read as the canonical's Number() reads it. Each row is a
 * text and the seconds from now to its renew time there. */
static const char *anexpiryisreadasnumberreadsit(void) {
  static const char *EXPIRIES[][3] = {
      {"plain", "3600", "3540"},
      {"spaces", " 3600 ", "3540"},
      {"tabnl", "\t3600\n", "3540"},
      {"lead-nbsp", "\xc2\xa0" "3600", "3540"},
      {"trail-ideosp", "3600\xe3\x80\x80", "3540"},
      {"lead-feff", "\xef\xbb\xbf" "3600", "3540"},
      {"lead-ls", "\xe2\x80\xa8" "3600", "3540"},
      {"lead-nel", "\xc2\x85" "3600", "never"},
      {"trail-nel", "3600\xc2\x85", "never"},
      {"lead-zwsp", "\xe2\x80\x8b" "3600", "never"},
      {"hex", "0x10", "1"},
      {"hex-upper", "0X1F4", "440"},
      {"hex-spaces", " 0x1F4 ", "440"},
      {"octal", "0o1750", "940"},
      {"binary", "0b1111101000", "940"},
      {"hex-neg", "-0x10", "never"},
      {"hex-plus", "+0x10", "never"},
      {"hex-empty", "0x", "never"},
      {"hex-float", "0x1p10", "never"},
      {"octal-bad", "0o8", "never"},
      {"binary-bad", "0b2", "never"},
      {"exp", "1e3", "940"},
      {"exp-upper", "1E3", "940"},
      {"exp-plus", "1e+3", "940"},
      {"exp-neg", "1e-3", "1"},
      {"exp-empty", "1e", "never"},
      {"exp-only", "e3", "never"},
      {"point-lead", ".5e4", "4940"},
      {"point-trail", "5000.", "4940"},
      {"point-trail-exp", "5.e3", "4940"},
      {"point-only", ".", "never"},
      {"half", "0.5", "1"},
      {"plus", "+3600", "3540"},
      {"minus", "-3600", "never"},
      {"plus-only", "+", "never"},
      {"plus-space", "+ 3600", "never"},
      {"two-signs", "--3600", "never"},
      {"infinity", "Infinity", "never"},
      {"plus-infinity", "+Infinity", "never"},
      {"minus-infinity", "-Infinity", "never"},
      {"infinity-lower", "infinity", "never"},
      {"inf", "inf", "never"},
      {"nan-lower", "nan", "never"},
      {"nan", "NaN", "never"},
      {"underscore", "1_000", "never"},
      {"suffix-d", "1000d", "never"},
      {"suffix-f", "1000f", "never"},
      {"suffix-n", "1000n", "never"},
      {"suffix-l", "1000L", "never"},
      {"arabic-digits", "\xd9\xa1\xd9\xa0\xd9\xa0\xd9\xa0", "never"},
      {"fullwidth-digits", "\xef\xbc\x91\xef\xbc\x90\xef\xbc\x90\xef\xbc\x90", "never"},
      {"empty", "", "never"},
      {"blank", "   ", "never"},
      {"comma-group", "1,000", "never"},
      {"comma-point", "1000,5", "never"},
      {"trailing-text", "3600abc", "never"},
      {"inner-space", "36 00", "never"},
      {"huge-exp", "1e400", "never"},
      {"big", "1e30", "1e30"},
      {"big-digits", "1000000000000000000000000000000", "1e30"},
      {"lead-zeros", "00500", "440"},
      {"zero", "0", "never"},
      {"neg-zero", "-0", "never"},
      {"true-text", "true", "never"},
      {"null-text", "null", "never"},
  };
  static const struct {
    const char *label;
    double seconds;
    const char *wanted;
  } NUMBERS[] = {
      {"num-3600", 3600, "3540"},     {"num-1.5", 1.5, "1"},
      {"num-60.25", 60.25, "1"},      {"num-1e30", 1e30, "1e30"},
      {"num-0", 0, "never"},          {"num-negzero", -0.0, "never"},
      {"num-neg", -5, "never"},       {"num-inf", HUGE_VAL, "never"},
      {"num-neginf", -HUGE_VAL, "never"}, {"num-nan", NAN, "never"},
      {"num-max", DBL_MAX, "1e30"},   {"num-least", 4.9e-324, "1"},
      {"num-llong", 9223372036854775807.0, "1e30"},
      {"num-llong-ms", 9223372036854775.0, "1e30"},
      {"num-past-llong-ms", 9223372036854776.0, "1e30"},
  };
  const char *texts[][3] = {
      {"a thousand digits", many("", '9', 1000, ""), "never"},
      {"a thousand digits below zero", many("-", '9', 1000, ""), "never"},
      {"a thousand hex digits", many("0x", 'f', 1000, ""), "never"},
      {"256 hex digits", many("0x", 'f', 256, ""), "never"},
      {"255 hex digits", many("0x", 'f', 255, ""), "1e30"},
      {"a thousand zeros in hex", many("0x", '0', 1000, "1f4"), "440"},
      {"an exponent of a thousand digits", many("1e", '9', 1000, ""), "never"},
      {"an exponent of a thousand digits below zero", many("1e-", '9', 1000, ""), "never"},
      {"a thousand zeros after the point", many("0.", '0', 1000, "36e1004"), "3540"},
      {"a thousand zeros before it", many("36", '0', 1000, "e-998"), "3540"},
      {"the largest double", "1.7976931348623157e308", "1e30"},
      {"past the largest double", "1.7976931348623159e308", "never"},
      {"the least double", "4.9e-324", "1"},
      {"below the least double", "2e-324", "never"},
      {"the largest long long", "9223372036854775807", "1e30"},
      {"past the largest long long", "9223372036854775808", "1e30"},
      {"a byte that is not UTF-8", "3600\xff", "never"},
      {"a cut character", "3600\xe3\x80", "never"},
  };
  const char *apart = "";
  size_t index;

  for (index = 0; index < sizeof(EXPIRIES) / sizeof(EXPIRIES[0]); index++) {
    apart = rowapart(apart, EXPIRIES[index][0], sek_json_str(POOL, EXPIRIES[index][1]),
                     EXPIRIES[index][2]);
  }
  for (index = 0; index < sizeof(texts) / sizeof(texts[0]); index++) {
    apart = rowapart(apart, texts[index][0], sek_json_str(POOL, texts[index][1]), texts[index][2]);
  }
  for (index = 0; index < sizeof(NUMBERS) / sizeof(NUMBERS[0]); index++) {
    sek_json *value = sek_json_num(POOL, NUMBERS[index].seconds);
    apart = rowapart(apart, NUMBERS[index].label, value, NUMBERS[index].wanted);
  }

  return '\0' == *apart ? NULL : apart;
}

/* The language has no whole number of any size, so the port rounds a
 * literal in another radix itself: once, half to even. */
static const char *aliteralinanotherradixisroundedonce(void) {
  const struct {
    const char *text;
    double value;
  } ROWS[] = {
      {"0x1fffffffffffff", 9007199254740991.0},
      {"0x20000000000001", 9007199254740992.0},
      {"0x20000000000003", 9007199254740996.0},
      {"0x3fffffffffffff", 18014398509481984.0},
      {"0x8000000000000400", 9223372036854775808.0},
      {"0x8000000000000401", 9223372036854777856.0},
      {"0x800000000000040000000000", 39614081257132168796771975168.0},
      {"0x800000000000040000000001", 39614081257132177592864997376.0},
      {"0o400000000000000001", 9007199254740992.0},
      {"0o400000000000000003", 9007199254740996.0},
      {many("0xfffffffffffff8", '0', 242, ""), DBL_MAX},
      {many("0xfffffffffffffc", '0', 242, ""), HUGE_VAL},
      {many("0b", '1', 1024, ""), HUGE_VAL},
  };
  static const char *NONE[] = {
      "0x", "0x-1", "-0x10", "+0x10", "0x1g", "0b102", "0o8", "0x\xef\xbc\x91",
  };
  size_t index;

  for (index = 0; index < sizeof(ROWS) / sizeof(ROWS[0]); index++) {
    double got = sek_textnumber(ROWS[index].text);
    if (ROWS[index].value != got) {
      return sek_fmt(POOL, "%s: wanted %.17g, got %.17g", ROWS[index].text, ROWS[index].value, got);
    }
  }

  for (index = 0; index < sizeof(NONE) / sizeof(NONE[0]); index++) {
    double got = sek_textnumber(NONE[index]);
    if (got == got) {
      return sek_fmt(POOL, "%s was read as %.17g", NONE[index], got);
    }
  }

  return NULL;
}

/* The reader takes JSON's numbers and no others: what JSON.parse refuses
 * is refused here, alone and inside a store's answer. */
static const char *anumberthatisnotjsonsisrefused(void) {
  static const char *REFUSED[] = {
      "+1",   "01",   "-01",  "00",   "1.",    "-1.",   ".5",       "-.5",
      "+.5",  "1.e2", "1e",   "1e+",  "-",     "+",     ".",        "0x10",
      "[01]", "[1.]", "[.5]", "[+1]", "[1,]",  "[-]",   "{\"a\":01}",
      "{\"data\":{\"data\":{\"token\":01}}}",
  };
  static const char *READ[][2] = {
      {"0", "0"},
      {"-0", "0"},
      {"10", "10"},
      {"-1", "-1"},
      {"0.5", "0.5"},
      {"-0.5", "-0.5"},
      {"1e2", "100"},
      {"1E+2", "100"},
      {"1.5e-3", "0.0015"},
      {"0e0", "0"},
      {"[0,10,0.5]", "[0,10,0.5]"},
  };
  size_t index;

  for (index = 0; index < sizeof(REFUSED) / sizeof(REFUSED[0]); index++) {
    if (NULL != sek_json_parse(POOL, REFUSED[index])) {
      return sek_fmt(POOL, "%s was read", REFUSED[index]);
    }
  }

  for (index = 0; index < sizeof(READ) / sizeof(READ[0]); index++) {
    sek_json *read = sek_json_parse(POOL, READ[index][0]);

    WHY = NULL == read ? sek_fmt(POOL, "%s was refused", READ[index][0])
                       : same(READ[index][1], sek_json_stringify(POOL, read), READ[index][0]);
    if (NULL != WHY) {
      return WHY;
    }
  }

  return NULL;
}

/* Texts that JSON.parse refuses, and texts that it reads, each with what it
 * holds under `a`. */
static const char *atextisreadasjsonparsereadsit(void) {
  static const char *REFUSED[] = {
      "{\"a\":1} x", "{\"a\":1}{\"a\":2}", "{\"a\":1}}", "{\"a\":1},", "1 2", "[1]]", "truex",
      "nullx", "{\"a\":1 \"b\":2}", "[1 2]", "{\"a\":1]", "[1}", "{\"a\":1,}", "[1,]", "{,\"a\":1}",
      "[,1]", "{\"a\":1,,\"b\":2}", "[1,,2]", "{\"a\"}", "{\"a\" 1}", "{\"a\"=1}", "{\"a\":}",
      "{\"a\"::1}", "{a:1}", "{'a':1}", "'a'", "tru", "True", "undefined", "\"\\q\"", "\"\\'\"",
      "\"\\x41\"", "\"\\U0041\"", "\"\\0\"", "\"\\\n\"", "/* c */{\"a\":1}", "{\"a\":1/* c */}",
      "{\"a\":1}//c", "{\"a\":1//c\n}", "#c\n{\"a\":1}", "\"x\001y\"", "\"x\ty\"", "\"x\ny\"",
      "\"x\ry\"", "\"x\037y\"", "{\"x\ty\":1}", "[\f1]", "[\v1]", "[\0341]", "[\302\2051]",
      "[\302\2401]", "[\341\232\2001]", "[\342\200\2001]", "[\342\200\2501]", "[\342\200\2571]",
      "[\342\201\2371]", "[\343\200\2001]", "\f1", "1\f", "{\"a\":\"b", "{\"a\":\"b\"", "{\"a\":",
      "{\"a\"", "{\"a", "{", "[1", "[", "\"a", "\"a\\", "\"a\\u00", "", " ",
  };
  static const char *READ[][2] = {
      {" \t\r\n{ \"b\" : [ ] , \"c\" : [ 1 , 2 ] , \"a\" : \"x\" } \t\r\n", "x"},
      {"{\"b\":{},\"c\":null,\"d\":true,\"e\":false,\"f\":-0.5e+1,\"a\":\"x\"}", "x"},
      {"{\"a\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u20AC\"}", "\"\\/\b\f\n\r\tA\303\251\342\202\254"},
      {"{\"a\":\"\\\\q\"}", "\\q"}, {"{\"a\":\"// \\\"/* \\\\\"}", "// \"/* \\"},
      {"{\"a\":\"\177\302\205\342\200\250\"}", "\177\302\205\342\200\250"},
      {"{\"a\":\"x\",\"a\":\"y\"}", "y"},
      {"{\"a\":\"x\",\"b\":1,\"a\":{\"a\":\"z\"},\"a\":\"y\"}", "y"},
      {"{\"\":\"x\",\"a\":\"y\"}", "y"},
  };
  size_t index;

  for (index = 0; index < sizeof(REFUSED) / sizeof(REFUSED[0]); index++) {
    if (NULL != sek_json_parse(POOL, REFUSED[index])) {
      return sek_fmt(POOL, "%s was read", sek_json_quote(POOL, REFUSED[index]));
    }
  }

  for (index = 0; index < sizeof(READ) / sizeof(READ[0]); index++) {
    sek_json *read = sek_json_parse(POOL, READ[index][0]);

    WHY = NULL == read ? sek_fmt(POOL, "%s was refused", READ[index][0])
                       : same(READ[index][1], sek_json_asstr(sek_json_dig(read, "a", NULL)),
                              READ[index][0]);
    if (NULL != WHY) {
      return WHY;
    }
  }

  return NULL;
}

/* A store, in a process of its own, that gives one answer: any bytes. */
static pid_t answering(const char *body, size_t len, const char **addr) {
  struct sockaddr_in at;
  socklen_t size = sizeof(at);
  int listener = socket(AF_INET, SOCK_STREAM, 0);
  const char *head =
      sek_fmt(POOL, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n", (int)len);
  pid_t child;

  memset(&at, 0, sizeof(at));
  at.sin_family = AF_INET;
  at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

  if (0 > listener || 0 != bind(listener, (struct sockaddr *)&at, sizeof(at)) ||
      0 != listen(listener, 1) || 0 != getsockname(listener, (struct sockaddr *)&at, &size)) {
    return -1;
  }
  *addr = sek_fmt(POOL, "http://127.0.0.1:%d", (int)ntohs(at.sin_port));

  child = fork();
  if (0 == child) {
    char dropped[1024];
    int conn;

    alarm(20);
    conn = accept(listener, NULL, NULL);
    if (0 > write(conn, head, strlen(head)) || 0 > write(conn, body, len) ||
        0 != shutdown(conn, SHUT_WR)) {
      _exit(1);
    }
    while (0 < read(conn, dropped, sizeof(dropped))) {
    }
    _exit(0);
  }
  close(listener);

  return child;
}

/* No C text holds a NUL, so what JSON.parse reads as a text with one in it
 * would be the piece in front: another secret, or another field's. */
static const char *anulinatextisrefused(void) {
  static const struct {
    const char *kind;
    const char *name;
    const char *body;
    size_t len;
    const char *want;
  } CASES[] = {
#define BODY(text) text, sizeof(text) - 1
      {"hashicorp", "api.a", BODY("{\"data\":{\"a\":\"x\"}}"), "x"},
      {"hashicorp", "api.a", BODY("{\"data\":{\"a\":\"x\\u0000y\"}}"), "malformed response"},
      {"hashicorp", "api.a", BODY("{\"data\":{\"a\\u0000b\":\"x\"}}"), "malformed response"},
      {"hashicorp", "api.a", BODY("{\"data\":{\"a\":\"x\",\"b\":\"\\u0000\"}}"), "malformed response"},
      {"hashicorp", "api.a", BODY("{\"data\":{\"a\":\"x\"}}\0"), "malformed response"},
      {"awssecrets", "api.a", BODY("{\"SecretString\":\"{\\\"a\\\":\\\"x\\\"}\"}"), "x"},
      {"awssecrets", "api.a", BODY("{\"SecretString\":\"{\\\"a\\\":\\\"x\\\\u0000y\\\"}\"}"),
       "aws secretsmanager: undecodable secret"},
      {"awssecrets", "api.b", BODY("{\"SecretString\":\"{\\\"a\\\":\\\"x\\\\u0000y\\\"}\"}"),
       "aws secretsmanager: undecodable secret"},
      {"awssecrets", "api", BODY("{\"SecretString\":\"{\\\"value\\\\u0000\\\":\\\"x\\\"}\"}"),
       "aws secretsmanager: undecodable secret"},
      {"awssecrets", "api", BODY("{\"SecretString\":\"x\\u0000y\"}"), "malformed response"},
      {"awssecrets", "api", BODY("{\"SecretString\":\"x\\\\u0000y\"}"), "x\\u0000y"},
#undef BODY
  };
  size_t index;

  for (index = 0; index < sizeof(CASES) / sizeof(CASES[0]); index++) {
    sek_options *opts = options();
    sek_spec chain[1];
    Definition *plugins[2];
    sek_sekreto *secrets = NULL;
    const char *addr = NULL;
    char *found = NULL;
    pid_t child = answering(CASES[index].body, CASES[index].len, &addr);
    sek_err err;

    if (0 > child) {
      return "no store to ask";
    }

    chain[0] = sek_spec_new(CASES[index].kind);
    chain[0].addr = addr;
    chain[0].token = "t";
    chain[0].kvjson = "1";
    chain[0].region = "r";
    chain[0].keyid = "k";
    chain[0].secret = "s";

    plugins[0] = sek_plugin_hashicorp();
    plugins[1] = sek_plugin_awssecrets();
    opts->providers = chain;
    opts->count = 1;
    opts->plugins = plugins;
    opts->plugincount = 2;

    err = sek_new(POOL, opts, &secrets);
    if (NULL == err) {
      err = sek_try(secrets, CASES[index].name, &found);
    }
    waitpid(child, NULL, 0);

    if (NULL == err ? NULL == found || 0 != strcmp(CASES[index].want, found)
                    : NULL == strstr(err, CASES[index].want)) {
      return sek_fmt(POOL, "%s of %s: %s", CASES[index].name, CASES[index].body,
                     NULL != err ? err : NULL != found ? found : "a miss");
    }
  }

  return NULL;
}

/* ---- the runner ---------------------------------------------------- */

static void runcase(const char *name, checkfn body) {
  const char *why;

  if (NULL != ONLY && 0 != strcmp(ONLY, name)) {
    return;
  }

  why = body();

  if (NULL == why) {
    PASSCOUNT++;
    printf("ok   - %s\n", name);
  } else {
    FAILCOUNT++;
    printf("FAIL - %s\n       %s\n", name, why);
  }
}

int main(int argc, char **argv) {
  /* Only the second run asks for its locale: the first is in C's own. */
  if (NULL != getenv("SEKRETO_DECIMAL_POINT")) {
    setlocale(LC_ALL, "");
  }

  POOL = sek_pool_new();

  if (1 < argc) {
    ONLY = argv[1];
  }

  runcase("fullset", thefullsetholdseverykind);
  runcase("everykind", everykindbuildsfromaspec);
  runcase("cli", theclipassesthefullset);
  runcase("builtinsalone", builtinsneednoplugin);
  runcase("oneplugin", onepluginisenough);
  runcase("unknownkind", akindthatwasnotpassedin);
  runcase("repeatedstore", arepeatedstorename);
  runcase("storename", astorenamemustbeatag);
  runcase("sekretoerror", asekretoerrorcomesbackout);
  runcase("kvjson", adocumentskvisjudgedaswritten);
  runcase("kvinfinite", aninfinitekvisnoversion);
  runcase("othererror", anyothererroristhehostsreport);
  runcase("notaplugin", adefinitionthatisnotaproviderplugin);
  runcase("customkind", acustomkindisonecall);
  runcase("replacebuiltin", apluginmayreplaceabuiltin);
  runcase("liveprovider", aliveproviderjoinsthechain);
  runcase("close", closetearsthechaindown);
  runcase("specroundtrip", everyspecfieldsurvives);
  runcase("corearchive", thecorearchiveneedsnoplugin);
  runcase("oneobject", onepluginneedsonlyitself);
  runcase("fullsetobject", thefullsetisoneobject);
  runcase("surrogates", asurrogatepairisonecharacter);
  runcase("locale", thelocaleistheoneasked);
  runcase("numbers", anumberisjsonsinanylocale);
  runcase("grammar", anumberthatisnotjsonsisrefused);
  runcase("jsontext", atextisreadasjsonparsereadsit);
  runcase("nul", anulinatextisrefused);
  runcase("textexpiry", atextexpiryisawholenumberornone);
  runcase("numberexpiry", anexpiryisreadasnumberreadsit);
  runcase("radixrounding", aliteralinanotherradixisroundedonce);
  runcase("roundsread", adocumentsroundcountisacountornone);

  printf("\n%d passed, %d failed\n", PASSCOUNT, FAILCOUNT);

  sek_pool_free(POOL);

  return 0 == FAILCOUNT ? 0 : 1;
}
