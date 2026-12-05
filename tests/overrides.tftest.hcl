# Funcionalidad nueva: metric_name (ACL y regla), name_override (ACL, IP set, regex pattern set) y tags por ACL/IP set.
# Todo es opcional: sin estas opciones rige tests/backward_compat.tftest.hcl.

mock_provider "aws" {
  alias = "project"

  # ARN válidos para los atributos computados (el provider valida el formato de ARN al referenciarlos).
  mock_resource "aws_wafv2_web_acl" {
    defaults = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/demo/11111111-1111-1111-1111-111111111111" }
  }
  mock_resource "aws_wafv2_ip_set" {
    defaults = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/demo/22222222-2222-2222-2222-222222222222" }
  }
  mock_resource "aws_wafv2_regex_pattern_set" {
    defaults = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/regexpatternset/demo/33333333-3333-3333-3333-333333333333" }
  }
}

override_resource {
  target = aws_wafv2_ip_set.ip_set["api-ips"]
  values = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/demo/00000001-0000-0000-0000-000000000000" }
}
override_resource {
  target = aws_wafv2_ip_set.ip_set["api-ips-default"]
  values = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/demo/00000002-0000-0000-0000-000000000000" }
}
override_resource {
  target = aws_wafv2_regex_pattern_set.regex_pattern["api-rx"]
  values = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/regexpatternset/demo/00000003-0000-0000-0000-000000000000" }
}
override_resource {
  target = aws_wafv2_regex_pattern_set.regex_pattern["api-rx-default"]
  values = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/regexpatternset/demo/00000004-0000-0000-0000-000000000000" }
}

variables {
  client      = "acme"
  project     = "demo"
  environment = "dev"
}

run "metric_name_de_acl_y_regla" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        metric_name   = "my-acl-metric"
        rules = [
          { enabled = true, name = "custom", priority = 0, metric_name = "custom-metric", statement = { geo_match_statement = { country_codes = ["RU"] } } },
          { enabled = true, name = "default-metric", priority = 1, statement = { geo_match_statement = { country_codes = ["CN"] } } },
        ]
      }
      "other" = {
        scope         = "REGIONAL"
        description   = "ACL sin override"
        default_allow = true
        rules         = []
      }
    }
  }

  assert {
    condition     = aws_wafv2_web_acl.waf["api"].visibility_config[0].metric_name == "my-acl-metric"
    error_message = "metric_name del ACL no se aplicó"
  }
  assert {
    condition     = aws_wafv2_web_acl.waf["other"].visibility_config[0].metric_name == "acme-demo-dev-waf-log-other"
    error_message = "Un ACL sin override debe conservar el metric_name por defecto"
  }
  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : r.visibility_config[0].metric_name if r.name == "custom"][0] == "custom-metric"
    error_message = "metric_name de la regla no se aplicó"
  }
  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : r.visibility_config[0].metric_name if r.name == "default-metric"][0] == "acme-demo-dev-rule-log-default-metric"
    error_message = "Una regla sin override debe conservar el metric_name por defecto"
  }
}

run "metric_name_igual_al_nombre_de_la_regla" {
  command = apply

  # Caso de adopción: conservar el metric_name histórico (= nombre de la regla) para no cegar alarmas por dimensión Rule.
  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        metric_name   = "legacy-acl-name"
        rules = [
          { enabled = true, name = "rate-write", priority = 0, metric_name = "rate-write", statement = { rate_based_statement = { limit = 100 } } },
        ]
      }
    }
  }

  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : r.visibility_config[0].metric_name if r.name == "rate-write"][0] == "rate-write"
    error_message = "El metric_name de la regla debe poder ser igual a su nombre"
  }
}

run "name_override_de_acl_ip_set_y_regex" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        name_override = "legacy-acl"
        rules = [
          {
            enabled  = true
            name     = "ips"
            priority = 0
            statement = {
              ip_set = { description = "ips", addresses = ["203.0.113.0/24"], name_override = "legacy-ipset-v4" }
            }
          },
          {
            enabled  = true
            name     = "ips-default"
            priority = 1
            statement = {
              ip_set = { description = "ips", addresses = ["198.51.100.0/24"] }
            }
          },
          {
            enabled  = true
            name     = "rx"
            priority = 2
            statement = {
              regex_pattern = { regex_strings = ["^/a.*"], text_transformations = ["NONE"], name_override = "legacy-regex" }
            }
          },
          {
            enabled  = true
            name     = "rx-default"
            priority = 3
            statement = {
              regex_pattern = { regex_strings = ["^/b.*"], text_transformations = ["NONE"] }
            }
          },
        ]
      }
    }
  }

  assert {
    condition     = aws_wafv2_web_acl.waf["api"].name == "legacy-acl" && aws_wafv2_web_acl.waf["api"].tags == tomap({ name = "legacy-acl", application = "api" })
    error_message = "name_override del ACL no se aplicó (el tag name debe seguir al nombre real)"
  }
  assert {
    condition     = sort(keys(aws_wafv2_ip_set.ip_set)) == tolist(["api-ips", "api-ips-default"])
    error_message = "name_override no debe cambiar las claves for_each del IP set"
  }
  assert {
    condition     = aws_wafv2_ip_set.ip_set["api-ips"].name == "legacy-ipset-v4" && aws_wafv2_ip_set.ip_set["api-ips"].tags == tomap({ name = "legacy-ipset-v4", application = "api" })
    error_message = "name_override del IP set no se aplicó"
  }
  assert {
    condition     = aws_wafv2_ip_set.ip_set["api-ips-default"].name == "acme-demo-dev-ip-set-ips-default"
    error_message = "Un IP set sin override debe conservar el nombre por defecto"
  }
  assert {
    condition     = sort(keys(aws_wafv2_regex_pattern_set.regex_pattern)) == tolist(["api-rx", "api-rx-default"])
    error_message = "name_override no debe cambiar las claves for_each del regex pattern set"
  }
  assert {
    condition     = aws_wafv2_regex_pattern_set.regex_pattern["api-rx"].name == "legacy-regex" && aws_wafv2_regex_pattern_set.regex_pattern["api-rx-default"].name == "acme-demo-dev-pattern-rx-default"
    error_message = "name_override del regex pattern set no se aplicó correctamente"
  }
  assert {
    condition     = aws_wafv2_regex_pattern_set.regex_pattern["api-rx"].tags == tomap({ name = "legacy-regex", application = "api" }) && aws_wafv2_regex_pattern_set.regex_pattern["api-rx-default"].tags == tomap({ name = "acme-demo-dev-pattern-rx-default", application = "api" })
    error_message = "El tag name del regex pattern set debe seguir al nombre real"
  }
  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : r.statement[0].ip_set_reference_statement[0].arn == aws_wafv2_ip_set.ip_set["api-ips"].arn if r.name == "ips"][0]
    error_message = "La regla debe seguir referenciando el IP set renombrado"
  }
}

run "tags_adicionales" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        tags          = { Purpose = "edge", Owner = "team-a" }
        rules = [
          {
            enabled  = true
            name     = "ips"
            priority = 0
            statement = {
              ip_set = { description = "ips", addresses = ["203.0.113.0/24"], tags = { Purpose = "incident" } }
            }
          },
        ]
      }
    }
  }

  assert {
    condition     = aws_wafv2_web_acl.waf["api"].tags == tomap({ name = "acme-demo-dev-waf-api", application = "api", Purpose = "edge", Owner = "team-a" })
    error_message = "Los tags adicionales del ACL no se combinaron con name/application"
  }
  assert {
    condition     = aws_wafv2_ip_set.ip_set["api-ips"].tags == tomap({ name = "acme-demo-dev-ip-set-ips", application = "api", Purpose = "incident" })
    error_message = "Los tags adicionales del IP set no se combinaron con name/application"
  }
}

run "rechaza_tags_reservados_en_acl" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        tags          = { name = "otro" }
        rules         = []
      }
    }
  }

  expect_failures = [var.waf_config]
}

run "rechaza_tags_reservados_en_ip_set" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "ips", priority = 0, statement = { ip_set = { description = "ips", addresses = ["203.0.113.0/24"], tags = { application = "otro" } } } },
        ]
      }
    }
  }

  expect_failures = [var.waf_config]
}

run "rechaza_metric_name_invalido_en_regla" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "x", priority = 0, metric_name = "con espacios", statement = { geo_match_statement = { country_codes = ["RU"] } } },
        ]
      }
    }
  }

  expect_failures = [var.waf_config]
}

run "rechaza_metric_name_invalido_en_acl" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        metric_name   = ""
        rules         = []
      }
    }
  }

  expect_failures = [var.waf_config]
}

run "rechaza_name_override_invalido_en_ip_set" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "ips", priority = 0, statement = { ip_set = { description = "ips", addresses = ["203.0.113.0/24"], name_override = "no valido!" } } },
        ]
      }
    }
  }

  expect_failures = [var.waf_config]
}

run "rechaza_name_override_invalido_en_regex" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "rx", priority = 0, statement = { regex_pattern = { regex_strings = ["^/a"], text_transformations = ["NONE"], name_override = "no/valido" } } },
        ]
      }
    }
  }

  expect_failures = [var.waf_config]
}

run "rechaza_name_override_invalido_en_acl" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        name_override = "nombre con espacios"
        rules         = []
      }
    }
  }

  expect_failures = [var.waf_config]
}
