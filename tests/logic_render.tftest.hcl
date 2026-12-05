# Estructura exacta renderizada para cada posición del árbol de statements (raíz, hijos de and/or, not, scope-down).
# Cada hoja usa un search_string/regex único y un selector distinto, de modo que cualquier bloque que no se renderice,
# se renderice en otro lugar o pierda sus transformaciones cambie la cadena canónica y haga fallar el test.

mock_provider "aws" {
  alias = "project"

  mock_resource "aws_wafv2_web_acl" {
    defaults = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/demo/11111111-1111-1111-1111-111111111111" }
  }
}

variables {
  client      = "acme"
  project     = "demo"
  environment = "dev"
}

run "raiz_regex_match_m" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "rm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "RM:rm-m:0LOWERCASE,1URL_DECODE:100"
    error_message = "regex_match raiz selector m"
  }
}

run "raiz_regex_match_u" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "rm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "RM:rm-u:0LOWERCASE,1URL_DECODE:010"
    error_message = "regex_match raiz selector u"
  }
}

run "raiz_regex_match_q" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "rm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "RM:rm-q:0LOWERCASE,1URL_DECODE:001"
    error_message = "regex_match raiz selector q"
  }
}

run "raiz_regex_match_h" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "rm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "RM:rm-h:0LOWERCASE,1URL_DECODE:000x-h"
    error_message = "regex_match raiz selector h"
  }
}

run "raiz_byte_match_m" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "BM:CONTAINS:bm-m:1LOWERCASE,2URL_DECODE:100"
    error_message = "byte_match raiz selector m"
  }
}

run "raiz_byte_match_u" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "BM:CONTAINS:bm-u:1LOWERCASE,2URL_DECODE:010"
    error_message = "byte_match raiz selector u"
  }
}

run "raiz_byte_match_q" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "BM:CONTAINS:bm-q:1LOWERCASE,2URL_DECODE:001"
    error_message = "byte_match raiz selector q"
  }
}

run "raiz_byte_match_h" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "BM:CONTAINS:bm-h:1LOWERCASE,2URL_DECODE:000x-h"
    error_message = "byte_match raiz selector h"
  }
}

run "raiz_not_bm_m" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(BM:CONTAINS:bm-m:0LOWERCASE,1URL_DECODE:100)"
    error_message = "not raiz bm m"
  }
}

run "raiz_not_bm_u" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(BM:CONTAINS:bm-u:0LOWERCASE,1URL_DECODE:010)"
    error_message = "not raiz bm u"
  }
}

run "raiz_not_bm_q" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(BM:CONTAINS:bm-q:0LOWERCASE,1URL_DECODE:001)"
    error_message = "not raiz bm q"
  }
}

run "raiz_not_bm_h" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(BM:CONTAINS:bm-h:0LOWERCASE,1URL_DECODE:000x-h)"
    error_message = "not raiz bm h"
  }
}

run "raiz_not_rm_m" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { not_statement = { statement = { regex_match_statement = { regex_string = "rm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(RM:rm-m:0LOWERCASE,1URL_DECODE:100)"
    error_message = "not raiz rm m"
  }
}

run "raiz_not_rm_u" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { not_statement = { statement = { regex_match_statement = { regex_string = "rm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(RM:rm-u:0LOWERCASE,1URL_DECODE:010)"
    error_message = "not raiz rm u"
  }
}

run "raiz_not_rm_q" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { not_statement = { statement = { regex_match_statement = { regex_string = "rm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(RM:rm-q:0LOWERCASE,1URL_DECODE:001)"
    error_message = "not raiz rm q"
  }
}

run "raiz_not_rm_h" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { not_statement = { statement = { regex_match_statement = { regex_string = "rm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(RM:rm-h:0LOWERCASE,1URL_DECODE:000x-h)"
    error_message = "not raiz rm h"
  }
}

run "raiz_and_todos_los_hijos" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { and_statement = { statements = [{ byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } }, { regex_match_statement = { regex_string = "rm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } }, { regex_match_statement = { regex_string = "rm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } }, { regex_match_statement = { regex_string = "rm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } }, { regex_match_statement = { regex_string = "rm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } } }] } } },
        ]
      }
    }
  }

  assert {
    condition     = toset([for s in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].and_statement[0].statement : join(";", concat([for b in s.byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in s.regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in s.not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"]))]) == toset(["BM:CONTAINS:bm-m:0LOWERCASE,1URL_DECODE:100", "BM:CONTAINS:bm-u:0LOWERCASE,1URL_DECODE:010", "BM:CONTAINS:bm-q:0LOWERCASE,1URL_DECODE:001", "BM:CONTAINS:bm-h:0LOWERCASE,1URL_DECODE:000x-h", "RM:rm-m:0LOWERCASE,1URL_DECODE:100", "RM:rm-u:0LOWERCASE,1URL_DECODE:010", "RM:rm-q:0LOWERCASE,1URL_DECODE:001", "RM:rm-h:0LOWERCASE,1URL_DECODE:000x-h", "NOT(BM:CONTAINS:bm-m:0LOWERCASE,1URL_DECODE:100)", "NOT(BM:CONTAINS:bm-u:0LOWERCASE,1URL_DECODE:010)", "NOT(BM:CONTAINS:bm-q:0LOWERCASE,1URL_DECODE:001)", "NOT(BM:CONTAINS:bm-h:0LOWERCASE,1URL_DECODE:000x-h)", "NOT(RM:rm-m:0LOWERCASE,1URL_DECODE:100)", "NOT(RM:rm-u:0LOWERCASE,1URL_DECODE:010)", "NOT(RM:rm-q:0LOWERCASE,1URL_DECODE:001)", "NOT(RM:rm-h:0LOWERCASE,1URL_DECODE:000x-h)"]) && length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].and_statement[0].statement) == 16
    error_message = "hijos de and en la raiz"
  }
}

run "raiz_or_todos_los_hijos" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { or_statement = { statements = [{ byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } }, { regex_match_statement = { regex_string = "rm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } }, { regex_match_statement = { regex_string = "rm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } }, { regex_match_statement = { regex_string = "rm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } }, { regex_match_statement = { regex_string = "rm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } } }] } } },
        ]
      }
    }
  }

  assert {
    condition     = toset([for s in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].or_statement[0].statement : join(";", concat([for b in s.byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in s.regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in s.not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"]))]) == toset(["BM:CONTAINS:bm-m:0LOWERCASE,1URL_DECODE:100", "BM:CONTAINS:bm-u:0LOWERCASE,1URL_DECODE:010", "BM:CONTAINS:bm-q:0LOWERCASE,1URL_DECODE:001", "BM:CONTAINS:bm-h:0LOWERCASE,1URL_DECODE:000x-h", "RM:rm-m:0LOWERCASE,1URL_DECODE:100", "RM:rm-u:0LOWERCASE,1URL_DECODE:010", "RM:rm-q:0LOWERCASE,1URL_DECODE:001", "RM:rm-h:0LOWERCASE,1URL_DECODE:000x-h", "NOT(BM:CONTAINS:bm-m:0LOWERCASE,1URL_DECODE:100)", "NOT(BM:CONTAINS:bm-u:0LOWERCASE,1URL_DECODE:010)", "NOT(BM:CONTAINS:bm-q:0LOWERCASE,1URL_DECODE:001)", "NOT(BM:CONTAINS:bm-h:0LOWERCASE,1URL_DECODE:000x-h)", "NOT(RM:rm-m:0LOWERCASE,1URL_DECODE:100)", "NOT(RM:rm-u:0LOWERCASE,1URL_DECODE:010)", "NOT(RM:rm-q:0LOWERCASE,1URL_DECODE:001)", "NOT(RM:rm-h:0LOWERCASE,1URL_DECODE:000x-h)"]) && length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].or_statement[0].statement) == 16
    error_message = "hijos de or en la raiz"
  }
}

run "sd_bm_m" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "BM:CONTAINS:bm-m:0LOWERCASE,1URL_DECODE:100"
    error_message = "scope-down bm m"
  }
}

run "sd_bm_u" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "BM:CONTAINS:bm-u:0LOWERCASE,1URL_DECODE:010"
    error_message = "scope-down bm u"
  }
}

run "sd_bm_q" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "BM:CONTAINS:bm-q:0LOWERCASE,1URL_DECODE:001"
    error_message = "scope-down bm q"
  }
}

run "sd_bm_h" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "BM:CONTAINS:bm-h:0LOWERCASE,1URL_DECODE:000x-h"
    error_message = "scope-down bm h"
  }
}

run "sd_rm_m" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { regex_match_statement = { regex_string = "rm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "RM:rm-m:0LOWERCASE,1URL_DECODE:100"
    error_message = "scope-down rm m"
  }
}

run "sd_rm_u" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { regex_match_statement = { regex_string = "rm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "RM:rm-u:0LOWERCASE,1URL_DECODE:010"
    error_message = "scope-down rm u"
  }
}

run "sd_rm_q" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { regex_match_statement = { regex_string = "rm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "RM:rm-q:0LOWERCASE,1URL_DECODE:001"
    error_message = "scope-down rm q"
  }
}

run "sd_rm_h" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { regex_match_statement = { regex_string = "rm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "RM:rm-h:0LOWERCASE,1URL_DECODE:000x-h"
    error_message = "scope-down rm h"
  }
}

run "sd_not_bm_m" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(BM:CONTAINS:bm-m:0LOWERCASE,1URL_DECODE:100)"
    error_message = "scope-down not bm m"
  }
}

run "sd_not_bm_u" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(BM:CONTAINS:bm-u:0LOWERCASE,1URL_DECODE:010)"
    error_message = "scope-down not bm u"
  }
}

run "sd_not_bm_q" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(BM:CONTAINS:bm-q:0LOWERCASE,1URL_DECODE:001)"
    error_message = "scope-down not bm q"
  }
}

run "sd_not_bm_h" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(BM:CONTAINS:bm-h:0LOWERCASE,1URL_DECODE:000x-h)"
    error_message = "scope-down not bm h"
  }
}

run "sd_not_rm_m" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { not_statement = { statement = { regex_match_statement = { regex_string = "rm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(RM:rm-m:0LOWERCASE,1URL_DECODE:100)"
    error_message = "scope-down not rm m"
  }
}

run "sd_not_rm_u" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { not_statement = { statement = { regex_match_statement = { regex_string = "rm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(RM:rm-u:0LOWERCASE,1URL_DECODE:010)"
    error_message = "scope-down not rm u"
  }
}

run "sd_not_rm_q" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { not_statement = { statement = { regex_match_statement = { regex_string = "rm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(RM:rm-q:0LOWERCASE,1URL_DECODE:001)"
    error_message = "scope-down not rm q"
  }
}

run "sd_not_rm_h" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { not_statement = { statement = { regex_match_statement = { regex_string = "rm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = join(";", concat([for b in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"])) == "NOT(RM:rm-h:0LOWERCASE,1URL_DECODE:000x-h)"
    error_message = "scope-down not rm h"
  }
}

run "sd_and_todos_los_hijos" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { and_statement = { statements = [{ byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } }, { regex_match_statement = { regex_string = "rm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } }, { regex_match_statement = { regex_string = "rm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } }, { regex_match_statement = { regex_string = "rm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } }, { regex_match_statement = { regex_string = "rm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } } }] } } } } },
        ]
      }
    }
  }

  assert {
    condition     = toset([for s in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].and_statement[0].statement : join(";", concat([for b in s.byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in s.regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in s.not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"]))]) == toset(["BM:CONTAINS:bm-m:0LOWERCASE,1URL_DECODE:100", "BM:CONTAINS:bm-u:0LOWERCASE,1URL_DECODE:010", "BM:CONTAINS:bm-q:0LOWERCASE,1URL_DECODE:001", "BM:CONTAINS:bm-h:0LOWERCASE,1URL_DECODE:000x-h", "RM:rm-m:0LOWERCASE,1URL_DECODE:100", "RM:rm-u:0LOWERCASE,1URL_DECODE:010", "RM:rm-q:0LOWERCASE,1URL_DECODE:001", "RM:rm-h:0LOWERCASE,1URL_DECODE:000x-h", "NOT(BM:CONTAINS:bm-m:0LOWERCASE,1URL_DECODE:100)", "NOT(BM:CONTAINS:bm-u:0LOWERCASE,1URL_DECODE:010)", "NOT(BM:CONTAINS:bm-q:0LOWERCASE,1URL_DECODE:001)", "NOT(BM:CONTAINS:bm-h:0LOWERCASE,1URL_DECODE:000x-h)", "NOT(RM:rm-m:0LOWERCASE,1URL_DECODE:100)", "NOT(RM:rm-u:0LOWERCASE,1URL_DECODE:010)", "NOT(RM:rm-q:0LOWERCASE,1URL_DECODE:001)", "NOT(RM:rm-h:0LOWERCASE,1URL_DECODE:000x-h)"]) && length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].and_statement[0].statement) == 16
    error_message = "hijos de and en scope-down"
  }
}

run "sd_or_todos_los_hijos" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { or_statement = { statements = [{ byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } }, { regex_match_statement = { regex_string = "rm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } }, { regex_match_statement = { regex_string = "rm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } }, { regex_match_statement = { regex_string = "rm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } }, { regex_match_statement = { regex_string = "rm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "bm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-m", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { method = true } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-u", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { uri_path = true } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-q", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { query_string = true } } } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "rm-h", text_transformations = ["LOWERCASE", "URL_DECODE"], field_to_match = { single_header = "x-h" } } } } }] } } } } },
        ]
      }
    }
  }

  assert {
    condition     = toset([for s in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].or_statement[0].statement : join(";", concat([for b in s.byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in s.regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"], [for n in s.not_statement : "NOT(${join(";", concat([for b in n.statement[0].byte_match_statement : "BM:${b.positional_constraint}:${b.search_string}:${join(",", sort([for t in b.text_transformation : "${t.priority}${t.type}"]))}:${length(b.field_to_match[0].method)}${length(b.field_to_match[0].uri_path)}${length(b.field_to_match[0].query_string)}${join(",", [for h in b.field_to_match[0].single_header : h.name])}"], [for r in n.statement[0].regex_match_statement : "RM:${r.regex_string}:${join(",", sort([for t in r.text_transformation : "${t.priority}${t.type}"]))}:${length(r.field_to_match[0].method)}${length(r.field_to_match[0].uri_path)}${length(r.field_to_match[0].query_string)}${join(",", [for h in r.field_to_match[0].single_header : h.name])}"]))})"]))]) == toset(["BM:CONTAINS:bm-m:0LOWERCASE,1URL_DECODE:100", "BM:CONTAINS:bm-u:0LOWERCASE,1URL_DECODE:010", "BM:CONTAINS:bm-q:0LOWERCASE,1URL_DECODE:001", "BM:CONTAINS:bm-h:0LOWERCASE,1URL_DECODE:000x-h", "RM:rm-m:0LOWERCASE,1URL_DECODE:100", "RM:rm-u:0LOWERCASE,1URL_DECODE:010", "RM:rm-q:0LOWERCASE,1URL_DECODE:001", "RM:rm-h:0LOWERCASE,1URL_DECODE:000x-h", "NOT(BM:CONTAINS:bm-m:0LOWERCASE,1URL_DECODE:100)", "NOT(BM:CONTAINS:bm-u:0LOWERCASE,1URL_DECODE:010)", "NOT(BM:CONTAINS:bm-q:0LOWERCASE,1URL_DECODE:001)", "NOT(BM:CONTAINS:bm-h:0LOWERCASE,1URL_DECODE:000x-h)", "NOT(RM:rm-m:0LOWERCASE,1URL_DECODE:100)", "NOT(RM:rm-u:0LOWERCASE,1URL_DECODE:010)", "NOT(RM:rm-q:0LOWERCASE,1URL_DECODE:001)", "NOT(RM:rm-h:0LOWERCASE,1URL_DECODE:000x-h)"]) && length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].or_statement[0].statement) == 16
    error_message = "hijos de or en scope-down"
  }
}
