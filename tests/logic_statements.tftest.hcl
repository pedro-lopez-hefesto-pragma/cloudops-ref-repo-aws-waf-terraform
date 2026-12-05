# Funcionalidad nueva: regex_match_statement, and/or/not_statement, scope_down_statement genérico y field_to_match
# ampliado del byte_match. Todo es opcional: sin estas opciones rige tests/backward_compat.tftest.hcl.
# Las combinaciones inválidas se rechazan con una precondition del Web ACL (locals.tf): nada se descarta en silencio.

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

run "regex_match_en_la_raiz" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "^/admin", text_transformations = ["LOWERCASE"], field_to_match = { uri_path = true } } } },
        ]
      }
    }
  }

  assert {
    condition     = one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement[0].regex_string == "^/admin" && length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement[0].field_to_match[0].uri_path) == 1 && length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement[0].field_to_match[0].method) == 0
    error_message = "regex_match_statement mal renderizado"
  }
  assert {
    condition     = toset([for t in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].regex_match_statement[0].text_transformation : "${t.priority}:${t.type}"]) == toset(["0:LOWERCASE"])
    error_message = "text_transformations del regex_match"
  }
}

run "byte_match_con_method_y_query_string" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { byte_match_statement = { positional_constraint = "EXACTLY", search_string = "POST", text_transformations = ["NONE"], field_to_match = { method = true } } } },
        ]
      }
    }
  }

  assert {
    condition     = length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement[0].field_to_match[0].method) == 1 && length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement[0].field_to_match[0].single_header) == 0 && length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].byte_match_statement[0].field_to_match[0].query_string) == 0
    error_message = "field_to_match method"
  }
}

run "and_con_not_anidado" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { and_statement = { statements = [{ byte_match_statement = { positional_constraint = "STARTS_WITH", search_string = "/api", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }, { not_statement = { statement = { regex_match_statement = { regex_string = "bot", text_transformations = ["NONE"], field_to_match = { single_header = "user-agent" } } } } }] } } },
        ]
      }
    }
  }

  assert {
    condition     = length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].and_statement[0].statement) == 2
    error_message = "and_statement debe tener 2 hijos"
  }
  assert {
    condition     = length([for s in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].and_statement[0].statement : s if contains([for b in s.byte_match_statement : b.search_string], "/api")]) == 1
    error_message = "hijo byte_match"
  }
  assert {
    condition     = length([for s in one(aws_wafv2_web_acl.waf["api"].rule).statement[0].and_statement[0].statement : s if contains([for n in s.not_statement : one([for r in n.statement[0].regex_match_statement : one([for h in r.field_to_match[0].single_header : h.name])])], "user-agent")]) == 1
    error_message = "hijo not(regex_match)"
  }
}

run "or_de_dos_regex" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { or_statement = { statements = [{ regex_match_statement = { regex_string = "^/a", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }, { regex_match_statement = { regex_string = "b=1", text_transformations = ["NONE"], field_to_match = { query_string = true } } }] } } },
        ]
      }
    }
  }

  assert {
    condition     = length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].or_statement[0].statement) == 2 && length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].and_statement) == 0
    error_message = "or_statement debe tener 2 hijos"
  }
}

run "not_en_la_raiz" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { not_statement = { statement = { byte_match_statement = { positional_constraint = "EXACTLY", search_string = "1", text_transformations = ["NONE"], field_to_match = { single_header = "x-debug" } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement[0].statement[0].byte_match_statement) == 1 && one(aws_wafv2_web_acl.waf["api"].rule).statement[0].not_statement[0].statement[0].byte_match_statement[0].search_string == "1"
    error_message = "not_statement mal renderizado"
  }
}

run "rate_con_scope_down_generico" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { and_statement = { statements = [{ byte_match_statement = { positional_constraint = "STARTS_WITH", search_string = "/login", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }, { byte_match_statement = { positional_constraint = "EXACTLY", search_string = "POST", text_transformations = ["NONE"], field_to_match = { method = true } } }] } } } } },
        ]
      }
    }
  }

  assert {
    condition     = length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].and_statement[0].statement) == 2
    error_message = "scope_down_statement and"
  }
  assert {
    condition     = one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].limit == 100
    error_message = "limit"
  }
}

run "rate_con_scope_down_byte_match" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { byte_match_statement = { positional_constraint = "STARTS_WITH", search_string = "/x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement) == 1
    error_message = "scope_down_statement byte_match"
  }
}

run "rate_con_scope_down_or_con_not" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { or_statement = { statements = [{ regex_match_statement = { regex_string = "^/a", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }, { not_statement = { statement = { byte_match_statement = { positional_constraint = "EXACTLY", search_string = "GET", text_transformations = ["NONE"], field_to_match = { method = true } } } } }] } } } } },
        ]
      }
    }
  }

  assert {
    condition     = length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].or_statement[0].statement) == 2
    error_message = "scope_down_statement or"
  }
}

run "rate_con_scope_down_not_y_regex" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { not_statement = { statement = { regex_match_statement = { regex_string = "^/a", text_transformations = ["NONE"], field_to_match = { uri_path = true } } } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement[0].statement[0].regex_match_statement) == 1
    error_message = "scope_down_statement not"
  }
}

run "rate_con_scope_down_regex_directo" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { regex_match_statement = { regex_string = "^/a", text_transformations = ["NONE"], field_to_match = { uri_path = true } } } } } },
        ]
      }
    }
  }

  assert {
    condition     = length(one(aws_wafv2_web_acl.waf["api"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].regex_match_statement) == 1
    error_message = "scope_down_statement regex_match"
  }
}

run "rechaza_regex_match_combinado_con_geo" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "^/x", text_transformations = ["NONE"], field_to_match = { uri_path = true } }, geo_match_statement = { country_codes = ["RU"] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_not_combinado_con_geo" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } } } }, geo_match_statement = { country_codes = ["RU"] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_and_combinado_con_geo" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { and_statement = { statements = [{ byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }] }, geo_match_statement = { country_codes = ["RU"] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_or_combinado_con_geo" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { or_statement = { statements = [{ byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }] }, geo_match_statement = { country_codes = ["RU"] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_regex_match_con_not" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "^/x", text_transformations = ["NONE"], field_to_match = { uri_path = true } }, not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } } } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_and_con_un_solo_statement" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { and_statement = { statements = [{ byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } } }] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_or_con_un_solo_statement" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { or_statement = { statements = [{ byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } } }] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_hijo_con_dos_tipos" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { and_statement = { statements = [{ byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } }, regex_match_statement = { regex_string = "^/x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_hijo_sin_tipo" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { and_statement = { statements = [{}, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_not_hijo_con_dos_tipos" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { not_statement = { statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } }, regex_match_statement = { regex_string = "^/x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_not_anidado_en_and_sin_tipo" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { and_statement = { statements = [{ not_statement = { statement = {} } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_not_anidado_en_or_sin_tipo" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { or_statement = { statements = [{ not_statement = { statement = {} } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_regex_match_con_dos_campos" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "^/x", text_transformations = ["NONE"], field_to_match = { uri_path = true, method = true } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_regex_match_sin_campo" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "^/x", text_transformations = ["NONE"], field_to_match = {} } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_byte_match_con_dos_campos" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true, uri_path = true } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_byte_match_sin_campo" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = {} } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_regex_match_sin_transformaciones" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "^/x", text_transformations = [], field_to_match = { uri_path = true } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_hijo_byte_match_sin_transformaciones" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { and_statement = { statements = [{ byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = [], field_to_match = { method = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_hijo_regex_sin_transformaciones" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { and_statement = { statements = [{ regex_match_statement = { regex_string = "^/x", text_transformations = [], field_to_match = { method = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_hijo_byte_match_con_dos_campos" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { or_statement = { statements = [{ byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true, uri_path = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_hijo_regex_con_dos_campos" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { or_statement = { statements = [{ regex_match_statement = { regex_string = "^/x", text_transformations = ["NONE"], field_to_match = { method = true, uri_path = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_scope_down_con_uri_prefixes" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_uri_starts_with = ["/a"], scope_down_statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } } } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_scope_down_sin_rate" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = -1, scope_down_statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } } } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_scope_down_and_con_un_statement" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { and_statement = { statements = [{ byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } } }] } } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_scope_down_or_con_un_statement" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { or_statement = { statements = [{ byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } } }] } } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_scope_down_hijo_con_dos_tipos" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { and_statement = { statements = [{ byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } }, regex_match_statement = { regex_string = "^/x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }] } } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_scope_down_dos_tipos" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } }, regex_match_statement = { regex_string = "^/x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_scope_down_sin_tipo" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = {} } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_scope_down_byte_match_sin_transformaciones" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = [], field_to_match = { method = true } } } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_scope_down_regex_con_dos_campos" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { regex_match_statement = { regex_string = "^/x", text_transformations = ["NONE"], field_to_match = { method = true, uri_path = true } } } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_scope_down_not_anidado_sin_tipo" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { rate_based_statement = { limit = 100, scope_down_statement = { and_statement = { statements = [{ not_statement = { statement = {} } }, { byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { uri_path = true } } }] } } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_regex_match_combinado_con_byte_match" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "^/x", field_to_match = { uri_path = true } }, byte_match_statement = { positional_constraint = "CONTAINS", search_string = "x", text_transformations = ["NONE"], field_to_match = { method = true } } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_regex_match_combinado_con_regex_pattern" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "^/x", field_to_match = { uri_path = true } }, regex_pattern = { regex_strings = ["^/a"], text_transformations = ["NONE"] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_regex_match_combinado_con_ip_set" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "^/x", field_to_match = { uri_path = true } }, ip_set = { description = "ips", addresses = ["203.0.113.0/24"] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_regex_match_combinado_con_rate" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "^/x", field_to_match = { uri_path = true } }, rate_based_statement = { limit = 100 } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_regex_match_combinado_con_sqli" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "^/x", field_to_match = { uri_path = true } }, sqli_match_statement = { all_query_match = true, text_transformations = ["URL_DECODE"] } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}

run "rechaza_regex_match_combinado_con_managed" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "r1", priority = 0, statement = { regex_match_statement = { regex_string = "^/x", field_to_match = { uri_path = true } }, managed_rule_group_statement = { rule_name = "AWSManagedRulesCommonRuleSet", vendor_name = "AWS" } } },
        ]
      }
    }
  }

  expect_failures = [aws_wafv2_web_acl.waf["api"]]
}
