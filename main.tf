resource "aws_wafv2_web_acl" "waf" {
  provider    = aws.project
  for_each    = var.waf_config
  name        = join("-", [var.client, var.project, var.environment, "waf", each.key])
  description = each.value.description
  scope       = each.value.scope

  default_action {
    dynamic "allow" {
      for_each = each.value.default_allow ? [1] : []
      content {}
    }
    dynamic "block" {
      for_each = !each.value.default_allow ? [1] : []
      content {}
    }
  }

  dynamic "rule" {
    for_each = [for rule in each.value.rules : rule if rule.enabled == true]
    content {
      name     = rule.value.name
      priority = rule.value.priority

      # LÓGICA: Solo action si NO es managed rule
      dynamic "action" {
        for_each = rule.value.statement.managed_rule_group_statement.rule_name == "" ? [1] : []
        content {
          # count = true tiene prioridad: la regla solo registra, no bloquea ni permite.
          dynamic "allow" {
            for_each = rule.value.allow && !rule.value.count ? [1] : []
            content {}
          }
          dynamic "block" {
            for_each = !rule.value.allow && !rule.value.count ? [1] : []
            content {}
          }
          dynamic "count" {
            for_each = rule.value.count ? [1] : []
            content {}
          }
        }
      }

      # LÓGICA: Solo override_action si ES managed rule
      # En grupos administrados, 'allow = true' (comportamiento histórico) o 'count = true' => Count del grupo.
      dynamic "override_action" {
        for_each = rule.value.statement.managed_rule_group_statement.rule_name != "" ? [1] : []
        content {
          dynamic "count" {
            for_each = rule.value.allow || rule.value.count ? [1] : []
            content {}
          }
          dynamic "none" {
            for_each = !(rule.value.allow || rule.value.count) ? [1] : []
            content {}
          }
        }
      }

      statement {
        # SOLO crear si scope NO está vacío
        dynamic "ip_set_reference_statement" {
          for_each = length(rule.value.statement.ip_set.addresses) > 0 ? [rule.value.statement.ip_set] : []
          content {
            arn = aws_wafv2_ip_set.ip_set["${each.key}-${rule.value.name}"].arn

            # OPCIONAL: evaluar la IP del encabezado (ej. X-Forwarded-For) cuando hay un proxy delante.
            dynamic "ip_set_forwarded_ip_config" {
              for_each = ip_set_reference_statement.value.forwarded_ip_config != null ? [ip_set_reference_statement.value.forwarded_ip_config] : []
              content {
                header_name       = ip_set_forwarded_ip_config.value.header_name
                fallback_behavior = ip_set_forwarded_ip_config.value.fallback_behavior
                position          = ip_set_forwarded_ip_config.value.position
              }
            }
          }
        }

        # SOLO crear si rule_name NO está vacío
        dynamic "managed_rule_group_statement" {
          for_each = rule.value.statement.managed_rule_group_statement.rule_name != "" ? [rule.value.statement.managed_rule_group_statement] : []
          content {
            name        = managed_rule_group_statement.value.rule_name
            vendor_name = managed_rule_group_statement.value.vendor_name

            dynamic "rule_action_override" {
              for_each = managed_rule_group_statement.value.rule_action_override
              content {
                name = rule_action_override.value.name
                action_to_use {
                  dynamic "allow" {
                    for_each = rule_action_override.value.action_to_use.allow ? [1] : []
                    content {}
                  }
                  dynamic "block" {
                    for_each = rule_action_override.value.action_to_use.block ? [1] : []
                    content {}
                  }
                  dynamic "count" {
                    for_each = rule_action_override.value.action_to_use.count ? [1] : []
                    content {}
                  }
                }
              }
            }
          }
        }

        # SOLO crear si transformations NO está vacía
        dynamic "sqli_match_statement" {
          for_each = length(rule.value.statement.sqli_match_statement.text_transformations) > 0 ? [rule.value.statement.sqli_match_statement] : []
          content {
            dynamic "field_to_match" {
              for_each = sqli_match_statement.value.all_query_match ? [1] : []
              content {
                all_query_arguments {}
              }
            }
            dynamic "text_transformation" {
              for_each = sqli_match_statement.value.text_transformations
              content {
                priority = index(sqli_match_statement.value.text_transformations, text_transformation.value) + 1
                type     = text_transformation.value
              }
            }
          }
        }

        # SOLO crear si country_codes NO está vacía
        dynamic "geo_match_statement" {
          for_each = length(rule.value.statement.geo_match_statement.country_codes) > 0 ? [rule.value.statement.geo_match_statement] : []
          content {
            country_codes = geo_match_statement.value.country_codes
          }
        }

        # SOLO crear si limit es positivo
        dynamic "rate_based_statement" {
          for_each = rule.value.statement.rate_based_statement.limit > 0 ? [rule.value.statement.rate_based_statement] : []
          content {
            limit                 = rate_based_statement.value.limit
            evaluation_window_sec = rate_based_statement.value.evaluation_window_sec
            # Con forwarded_ip_config la clave de agregación debe ser FORWARDED_IP.
            aggregate_key_type = rate_based_statement.value.forwarded_ip_config != null ? "FORWARDED_IP" : rate_based_statement.value.aggregate_key_type

            dynamic "forwarded_ip_config" {
              for_each = rate_based_statement.value.forwarded_ip_config != null ? [rate_based_statement.value.forwarded_ip_config] : []
              content {
                header_name       = forwarded_ip_config.value.header_name
                fallback_behavior = forwarded_ip_config.value.fallback_behavior
              }
            }

            # OPCIONAL: limitar solo las peticiones cuya ruta empieza con alguno de los prefijos.
            dynamic "scope_down_statement" {
              for_each = length(rate_based_statement.value.scope_down_uri_starts_with) > 0 ? [rate_based_statement.value.scope_down_uri_starts_with] : []
              content {
                # Un solo prefijo: byte_match directo.
                dynamic "byte_match_statement" {
                  for_each = length(scope_down_statement.value) == 1 ? [scope_down_statement.value[0]] : []
                  content {
                    positional_constraint = "STARTS_WITH"
                    search_string         = byte_match_statement.value
                    field_to_match {
                      uri_path {}
                    }
                    text_transformation {
                      priority = 0
                      type     = "NONE"
                    }
                  }
                }
                # Varios prefijos: OR (WAF exige al menos 2 sentencias).
                dynamic "or_statement" {
                  for_each = length(scope_down_statement.value) > 1 ? [1] : []
                  content {
                    dynamic "statement" {
                      for_each = scope_down_statement.value
                      content {
                        byte_match_statement {
                          positional_constraint = "STARTS_WITH"
                          search_string         = statement.value
                          field_to_match {
                            uri_path {}
                          }
                          text_transformation {
                            priority = 0
                            type     = "NONE"
                          }
                        }
                      }
                    }
                  }
                }
              }
            }

            # OPCIONAL: scope-down genérico (no se combina con scope_down_uri_starts_with: se valida).
            dynamic "scope_down_statement" {
              for_each = rate_based_statement.value.scope_down_statement != null ? [rate_based_statement.value.scope_down_statement] : []
              iterator = sd
              content {
                dynamic "byte_match_statement" {
                  for_each = sd.value.byte_match_statement != null ? [sd.value.byte_match_statement] : []
                  iterator = bm10
                  content {
                    positional_constraint = bm10.value.positional_constraint
                    search_string         = bm10.value.search_string
                    field_to_match {
                      dynamic "method" {
                        for_each = bm10.value.field_to_match.method ? [1] : []
                        content {}
                      }
                      dynamic "uri_path" {
                        for_each = bm10.value.field_to_match.uri_path ? [1] : []
                        content {}
                      }
                      dynamic "query_string" {
                        for_each = bm10.value.field_to_match.query_string ? [1] : []
                        content {}
                      }
                      dynamic "single_header" {
                        for_each = bm10.value.field_to_match.single_header != null ? [bm10.value.field_to_match.single_header] : []
                        content {
                          name = single_header.value
                        }
                      }
                    }
                    dynamic "text_transformation" {
                      for_each = [for i, t in bm10.value.text_transformations : { priority = i, type = t }]
                      iterator = tt10
                      content {
                        priority = tt10.value.priority
                        type     = tt10.value.type
                      }
                    }
                  }
                }

                dynamic "regex_match_statement" {
                  for_each = sd.value.regex_match_statement != null ? [sd.value.regex_match_statement] : []
                  iterator = rm10
                  content {
                    regex_string = rm10.value.regex_string
                    field_to_match {
                      dynamic "method" {
                        for_each = rm10.value.field_to_match.method ? [1] : []
                        content {}
                      }
                      dynamic "uri_path" {
                        for_each = rm10.value.field_to_match.uri_path ? [1] : []
                        content {}
                      }
                      dynamic "query_string" {
                        for_each = rm10.value.field_to_match.query_string ? [1] : []
                        content {}
                      }
                      dynamic "single_header" {
                        for_each = rm10.value.field_to_match.single_header != null ? [rm10.value.field_to_match.single_header] : []
                        content {
                          name = single_header.value
                        }
                      }
                    }
                    dynamic "text_transformation" {
                      for_each = [for i, t in rm10.value.text_transformations : { priority = i, type = t }]
                      iterator = rt10
                      content {
                        priority = rt10.value.priority
                        type     = rt10.value.type
                      }
                    }
                  }
                }

                dynamic "not_statement" {
                  for_each = sd.value.not_statement != null ? [sd.value.not_statement] : []
                  iterator = nt10
                  content {
                    statement {
                      dynamic "byte_match_statement" {
                        for_each = nt10.value.statement.byte_match_statement != null ? [nt10.value.statement.byte_match_statement] : []
                        iterator = bm11
                        content {
                          positional_constraint = bm11.value.positional_constraint
                          search_string         = bm11.value.search_string
                          field_to_match {
                            dynamic "method" {
                              for_each = bm11.value.field_to_match.method ? [1] : []
                              content {}
                            }
                            dynamic "uri_path" {
                              for_each = bm11.value.field_to_match.uri_path ? [1] : []
                              content {}
                            }
                            dynamic "query_string" {
                              for_each = bm11.value.field_to_match.query_string ? [1] : []
                              content {}
                            }
                            dynamic "single_header" {
                              for_each = bm11.value.field_to_match.single_header != null ? [bm11.value.field_to_match.single_header] : []
                              content {
                                name = single_header.value
                              }
                            }
                          }
                          dynamic "text_transformation" {
                            for_each = [for i, t in bm11.value.text_transformations : { priority = i, type = t }]
                            iterator = tt11
                            content {
                              priority = tt11.value.priority
                              type     = tt11.value.type
                            }
                          }
                        }
                      }

                      dynamic "regex_match_statement" {
                        for_each = nt10.value.statement.regex_match_statement != null ? [nt10.value.statement.regex_match_statement] : []
                        iterator = rm11
                        content {
                          regex_string = rm11.value.regex_string
                          field_to_match {
                            dynamic "method" {
                              for_each = rm11.value.field_to_match.method ? [1] : []
                              content {}
                            }
                            dynamic "uri_path" {
                              for_each = rm11.value.field_to_match.uri_path ? [1] : []
                              content {}
                            }
                            dynamic "query_string" {
                              for_each = rm11.value.field_to_match.query_string ? [1] : []
                              content {}
                            }
                            dynamic "single_header" {
                              for_each = rm11.value.field_to_match.single_header != null ? [rm11.value.field_to_match.single_header] : []
                              content {
                                name = single_header.value
                              }
                            }
                          }
                          dynamic "text_transformation" {
                            for_each = [for i, t in rm11.value.text_transformations : { priority = i, type = t }]
                            iterator = rt11
                            content {
                              priority = rt11.value.priority
                              type     = rt11.value.type
                            }
                          }
                        }
                      }
                    }
                  }
                }

                dynamic "and_statement" {
                  for_each = sd.value.and_statement != null ? [sd.value.and_statement] : []
                  iterator = and10
                  content {
                    dynamic "statement" {
                      for_each = and10.value.statements
                      iterator = chand10
                      content {
                        dynamic "byte_match_statement" {
                          for_each = chand10.value.byte_match_statement != null ? [chand10.value.byte_match_statement] : []
                          iterator = bm11
                          content {
                            positional_constraint = bm11.value.positional_constraint
                            search_string         = bm11.value.search_string
                            field_to_match {
                              dynamic "method" {
                                for_each = bm11.value.field_to_match.method ? [1] : []
                                content {}
                              }
                              dynamic "uri_path" {
                                for_each = bm11.value.field_to_match.uri_path ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = bm11.value.field_to_match.query_string ? [1] : []
                                content {}
                              }
                              dynamic "single_header" {
                                for_each = bm11.value.field_to_match.single_header != null ? [bm11.value.field_to_match.single_header] : []
                                content {
                                  name = single_header.value
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = [for i, t in bm11.value.text_transformations : { priority = i, type = t }]
                              iterator = tt11
                              content {
                                priority = tt11.value.priority
                                type     = tt11.value.type
                              }
                            }
                          }
                        }

                        dynamic "regex_match_statement" {
                          for_each = chand10.value.regex_match_statement != null ? [chand10.value.regex_match_statement] : []
                          iterator = rm11
                          content {
                            regex_string = rm11.value.regex_string
                            field_to_match {
                              dynamic "method" {
                                for_each = rm11.value.field_to_match.method ? [1] : []
                                content {}
                              }
                              dynamic "uri_path" {
                                for_each = rm11.value.field_to_match.uri_path ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = rm11.value.field_to_match.query_string ? [1] : []
                                content {}
                              }
                              dynamic "single_header" {
                                for_each = rm11.value.field_to_match.single_header != null ? [rm11.value.field_to_match.single_header] : []
                                content {
                                  name = single_header.value
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = [for i, t in rm11.value.text_transformations : { priority = i, type = t }]
                              iterator = rt11
                              content {
                                priority = rt11.value.priority
                                type     = rt11.value.type
                              }
                            }
                          }
                        }

                        dynamic "not_statement" {
                          for_each = chand10.value.not_statement != null ? [chand10.value.not_statement] : []
                          iterator = nt11
                          content {
                            statement {
                              dynamic "byte_match_statement" {
                                for_each = nt11.value.statement.byte_match_statement != null ? [nt11.value.statement.byte_match_statement] : []
                                iterator = bm12
                                content {
                                  positional_constraint = bm12.value.positional_constraint
                                  search_string         = bm12.value.search_string
                                  field_to_match {
                                    dynamic "method" {
                                      for_each = bm12.value.field_to_match.method ? [1] : []
                                      content {}
                                    }
                                    dynamic "uri_path" {
                                      for_each = bm12.value.field_to_match.uri_path ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = bm12.value.field_to_match.query_string ? [1] : []
                                      content {}
                                    }
                                    dynamic "single_header" {
                                      for_each = bm12.value.field_to_match.single_header != null ? [bm12.value.field_to_match.single_header] : []
                                      content {
                                        name = single_header.value
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = [for i, t in bm12.value.text_transformations : { priority = i, type = t }]
                                    iterator = tt12
                                    content {
                                      priority = tt12.value.priority
                                      type     = tt12.value.type
                                    }
                                  }
                                }
                              }

                              dynamic "regex_match_statement" {
                                for_each = nt11.value.statement.regex_match_statement != null ? [nt11.value.statement.regex_match_statement] : []
                                iterator = rm12
                                content {
                                  regex_string = rm12.value.regex_string
                                  field_to_match {
                                    dynamic "method" {
                                      for_each = rm12.value.field_to_match.method ? [1] : []
                                      content {}
                                    }
                                    dynamic "uri_path" {
                                      for_each = rm12.value.field_to_match.uri_path ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = rm12.value.field_to_match.query_string ? [1] : []
                                      content {}
                                    }
                                    dynamic "single_header" {
                                      for_each = rm12.value.field_to_match.single_header != null ? [rm12.value.field_to_match.single_header] : []
                                      content {
                                        name = single_header.value
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = [for i, t in rm12.value.text_transformations : { priority = i, type = t }]
                                    iterator = rt12
                                    content {
                                      priority = rt12.value.priority
                                      type     = rt12.value.type
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }

                dynamic "or_statement" {
                  for_each = sd.value.or_statement != null ? [sd.value.or_statement] : []
                  iterator = or10
                  content {
                    dynamic "statement" {
                      for_each = or10.value.statements
                      iterator = chor10
                      content {
                        dynamic "byte_match_statement" {
                          for_each = chor10.value.byte_match_statement != null ? [chor10.value.byte_match_statement] : []
                          iterator = bm11
                          content {
                            positional_constraint = bm11.value.positional_constraint
                            search_string         = bm11.value.search_string
                            field_to_match {
                              dynamic "method" {
                                for_each = bm11.value.field_to_match.method ? [1] : []
                                content {}
                              }
                              dynamic "uri_path" {
                                for_each = bm11.value.field_to_match.uri_path ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = bm11.value.field_to_match.query_string ? [1] : []
                                content {}
                              }
                              dynamic "single_header" {
                                for_each = bm11.value.field_to_match.single_header != null ? [bm11.value.field_to_match.single_header] : []
                                content {
                                  name = single_header.value
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = [for i, t in bm11.value.text_transformations : { priority = i, type = t }]
                              iterator = tt11
                              content {
                                priority = tt11.value.priority
                                type     = tt11.value.type
                              }
                            }
                          }
                        }

                        dynamic "regex_match_statement" {
                          for_each = chor10.value.regex_match_statement != null ? [chor10.value.regex_match_statement] : []
                          iterator = rm11
                          content {
                            regex_string = rm11.value.regex_string
                            field_to_match {
                              dynamic "method" {
                                for_each = rm11.value.field_to_match.method ? [1] : []
                                content {}
                              }
                              dynamic "uri_path" {
                                for_each = rm11.value.field_to_match.uri_path ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = rm11.value.field_to_match.query_string ? [1] : []
                                content {}
                              }
                              dynamic "single_header" {
                                for_each = rm11.value.field_to_match.single_header != null ? [rm11.value.field_to_match.single_header] : []
                                content {
                                  name = single_header.value
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = [for i, t in rm11.value.text_transformations : { priority = i, type = t }]
                              iterator = rt11
                              content {
                                priority = rt11.value.priority
                                type     = rt11.value.type
                              }
                            }
                          }
                        }

                        dynamic "not_statement" {
                          for_each = chor10.value.not_statement != null ? [chor10.value.not_statement] : []
                          iterator = nt11
                          content {
                            statement {
                              dynamic "byte_match_statement" {
                                for_each = nt11.value.statement.byte_match_statement != null ? [nt11.value.statement.byte_match_statement] : []
                                iterator = bm12
                                content {
                                  positional_constraint = bm12.value.positional_constraint
                                  search_string         = bm12.value.search_string
                                  field_to_match {
                                    dynamic "method" {
                                      for_each = bm12.value.field_to_match.method ? [1] : []
                                      content {}
                                    }
                                    dynamic "uri_path" {
                                      for_each = bm12.value.field_to_match.uri_path ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = bm12.value.field_to_match.query_string ? [1] : []
                                      content {}
                                    }
                                    dynamic "single_header" {
                                      for_each = bm12.value.field_to_match.single_header != null ? [bm12.value.field_to_match.single_header] : []
                                      content {
                                        name = single_header.value
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = [for i, t in bm12.value.text_transformations : { priority = i, type = t }]
                                    iterator = tt12
                                    content {
                                      priority = tt12.value.priority
                                      type     = tt12.value.type
                                    }
                                  }
                                }
                              }

                              dynamic "regex_match_statement" {
                                for_each = nt11.value.statement.regex_match_statement != null ? [nt11.value.statement.regex_match_statement] : []
                                iterator = rm12
                                content {
                                  regex_string = rm12.value.regex_string
                                  field_to_match {
                                    dynamic "method" {
                                      for_each = rm12.value.field_to_match.method ? [1] : []
                                      content {}
                                    }
                                    dynamic "uri_path" {
                                      for_each = rm12.value.field_to_match.uri_path ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = rm12.value.field_to_match.query_string ? [1] : []
                                      content {}
                                    }
                                    dynamic "single_header" {
                                      for_each = rm12.value.field_to_match.single_header != null ? [rm12.value.field_to_match.single_header] : []
                                      content {
                                        name = single_header.value
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = [for i, t in rm12.value.text_transformations : { priority = i, type = t }]
                                    iterator = rt12
                                    content {
                                      priority = rt12.value.priority
                                      type     = rt12.value.type
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }

        # SOLO crear si NO es null
        dynamic "byte_match_statement" {
          for_each = rule.value.statement.byte_match_statement != null ? [rule.value.statement.byte_match_statement] : []
          content {
            positional_constraint = byte_match_statement.value.positional_constraint
            field_to_match {
              dynamic "method" {
                for_each = byte_match_statement.value.field_to_match.method ? [1] : []
                content {}
              }
              dynamic "uri_path" {
                for_each = byte_match_statement.value.field_to_match.uri_path ? [1] : []
                content {}
              }
              dynamic "query_string" {
                for_each = byte_match_statement.value.field_to_match.query_string ? [1] : []
                content {}
              }
              dynamic "single_header" {
                for_each = byte_match_statement.value.field_to_match.single_header != null ? [byte_match_statement.value.field_to_match.single_header] : []
                content {
                  name = single_header.value
                }
              }
            }
            search_string = byte_match_statement.value.search_string
            dynamic "text_transformation" {
              for_each = byte_match_statement.value.text_transformations
              content {
                priority = index(byte_match_statement.value.text_transformations, text_transformation.value) + 1
                type     = text_transformation.value
              }
            }
          }
        }

        # SOLO crear si NO es null
        dynamic "regex_pattern_set_reference_statement" {
          for_each = rule.value.statement.regex_pattern != null ? [rule.value.statement.regex_pattern] : []
          content {
            arn = aws_wafv2_regex_pattern_set.regex_pattern["${each.key}-${rule.value.name}"].arn
            field_to_match {
              uri_path {}
            }
            dynamic "text_transformation" {
              for_each = regex_pattern_set_reference_statement.value.text_transformations
              content {
                priority = index(regex_pattern_set_reference_statement.value.text_transformations, text_transformation.value) + 1
                type     = text_transformation.value
              }
            }
          }
        }

        # NUEVOS: regex_match inline y statements lógicos (and / or / not). Se crean solo si están definidos.
        dynamic "regex_match_statement" {
          for_each = rule.value.statement.regex_match_statement != null ? [rule.value.statement.regex_match_statement] : []
          iterator = rm0
          content {
            regex_string = rm0.value.regex_string
            field_to_match {
              dynamic "method" {
                for_each = rm0.value.field_to_match.method ? [1] : []
                content {}
              }
              dynamic "uri_path" {
                for_each = rm0.value.field_to_match.uri_path ? [1] : []
                content {}
              }
              dynamic "query_string" {
                for_each = rm0.value.field_to_match.query_string ? [1] : []
                content {}
              }
              dynamic "single_header" {
                for_each = rm0.value.field_to_match.single_header != null ? [rm0.value.field_to_match.single_header] : []
                content {
                  name = single_header.value
                }
              }
            }
            dynamic "text_transformation" {
              for_each = [for i, t in rm0.value.text_transformations : { priority = i, type = t }]
              iterator = rt0
              content {
                priority = rt0.value.priority
                type     = rt0.value.type
              }
            }
          }
        }

        dynamic "not_statement" {
          for_each = rule.value.statement.not_statement != null ? [rule.value.statement.not_statement] : []
          iterator = nt0
          content {
            statement {
              dynamic "byte_match_statement" {
                for_each = nt0.value.statement.byte_match_statement != null ? [nt0.value.statement.byte_match_statement] : []
                iterator = bm1
                content {
                  positional_constraint = bm1.value.positional_constraint
                  search_string         = bm1.value.search_string
                  field_to_match {
                    dynamic "method" {
                      for_each = bm1.value.field_to_match.method ? [1] : []
                      content {}
                    }
                    dynamic "uri_path" {
                      for_each = bm1.value.field_to_match.uri_path ? [1] : []
                      content {}
                    }
                    dynamic "query_string" {
                      for_each = bm1.value.field_to_match.query_string ? [1] : []
                      content {}
                    }
                    dynamic "single_header" {
                      for_each = bm1.value.field_to_match.single_header != null ? [bm1.value.field_to_match.single_header] : []
                      content {
                        name = single_header.value
                      }
                    }
                  }
                  dynamic "text_transformation" {
                    for_each = [for i, t in bm1.value.text_transformations : { priority = i, type = t }]
                    iterator = tt1
                    content {
                      priority = tt1.value.priority
                      type     = tt1.value.type
                    }
                  }
                }
              }

              dynamic "regex_match_statement" {
                for_each = nt0.value.statement.regex_match_statement != null ? [nt0.value.statement.regex_match_statement] : []
                iterator = rm1
                content {
                  regex_string = rm1.value.regex_string
                  field_to_match {
                    dynamic "method" {
                      for_each = rm1.value.field_to_match.method ? [1] : []
                      content {}
                    }
                    dynamic "uri_path" {
                      for_each = rm1.value.field_to_match.uri_path ? [1] : []
                      content {}
                    }
                    dynamic "query_string" {
                      for_each = rm1.value.field_to_match.query_string ? [1] : []
                      content {}
                    }
                    dynamic "single_header" {
                      for_each = rm1.value.field_to_match.single_header != null ? [rm1.value.field_to_match.single_header] : []
                      content {
                        name = single_header.value
                      }
                    }
                  }
                  dynamic "text_transformation" {
                    for_each = [for i, t in rm1.value.text_transformations : { priority = i, type = t }]
                    iterator = rt1
                    content {
                      priority = rt1.value.priority
                      type     = rt1.value.type
                    }
                  }
                }
              }
            }
          }
        }

        dynamic "and_statement" {
          for_each = rule.value.statement.and_statement != null ? [rule.value.statement.and_statement] : []
          iterator = and0
          content {
            dynamic "statement" {
              for_each = and0.value.statements
              iterator = chand0
              content {
                dynamic "byte_match_statement" {
                  for_each = chand0.value.byte_match_statement != null ? [chand0.value.byte_match_statement] : []
                  iterator = bm1
                  content {
                    positional_constraint = bm1.value.positional_constraint
                    search_string         = bm1.value.search_string
                    field_to_match {
                      dynamic "method" {
                        for_each = bm1.value.field_to_match.method ? [1] : []
                        content {}
                      }
                      dynamic "uri_path" {
                        for_each = bm1.value.field_to_match.uri_path ? [1] : []
                        content {}
                      }
                      dynamic "query_string" {
                        for_each = bm1.value.field_to_match.query_string ? [1] : []
                        content {}
                      }
                      dynamic "single_header" {
                        for_each = bm1.value.field_to_match.single_header != null ? [bm1.value.field_to_match.single_header] : []
                        content {
                          name = single_header.value
                        }
                      }
                    }
                    dynamic "text_transformation" {
                      for_each = [for i, t in bm1.value.text_transformations : { priority = i, type = t }]
                      iterator = tt1
                      content {
                        priority = tt1.value.priority
                        type     = tt1.value.type
                      }
                    }
                  }
                }

                dynamic "regex_match_statement" {
                  for_each = chand0.value.regex_match_statement != null ? [chand0.value.regex_match_statement] : []
                  iterator = rm1
                  content {
                    regex_string = rm1.value.regex_string
                    field_to_match {
                      dynamic "method" {
                        for_each = rm1.value.field_to_match.method ? [1] : []
                        content {}
                      }
                      dynamic "uri_path" {
                        for_each = rm1.value.field_to_match.uri_path ? [1] : []
                        content {}
                      }
                      dynamic "query_string" {
                        for_each = rm1.value.field_to_match.query_string ? [1] : []
                        content {}
                      }
                      dynamic "single_header" {
                        for_each = rm1.value.field_to_match.single_header != null ? [rm1.value.field_to_match.single_header] : []
                        content {
                          name = single_header.value
                        }
                      }
                    }
                    dynamic "text_transformation" {
                      for_each = [for i, t in rm1.value.text_transformations : { priority = i, type = t }]
                      iterator = rt1
                      content {
                        priority = rt1.value.priority
                        type     = rt1.value.type
                      }
                    }
                  }
                }

                dynamic "not_statement" {
                  for_each = chand0.value.not_statement != null ? [chand0.value.not_statement] : []
                  iterator = nt1
                  content {
                    statement {
                      dynamic "byte_match_statement" {
                        for_each = nt1.value.statement.byte_match_statement != null ? [nt1.value.statement.byte_match_statement] : []
                        iterator = bm2
                        content {
                          positional_constraint = bm2.value.positional_constraint
                          search_string         = bm2.value.search_string
                          field_to_match {
                            dynamic "method" {
                              for_each = bm2.value.field_to_match.method ? [1] : []
                              content {}
                            }
                            dynamic "uri_path" {
                              for_each = bm2.value.field_to_match.uri_path ? [1] : []
                              content {}
                            }
                            dynamic "query_string" {
                              for_each = bm2.value.field_to_match.query_string ? [1] : []
                              content {}
                            }
                            dynamic "single_header" {
                              for_each = bm2.value.field_to_match.single_header != null ? [bm2.value.field_to_match.single_header] : []
                              content {
                                name = single_header.value
                              }
                            }
                          }
                          dynamic "text_transformation" {
                            for_each = [for i, t in bm2.value.text_transformations : { priority = i, type = t }]
                            iterator = tt2
                            content {
                              priority = tt2.value.priority
                              type     = tt2.value.type
                            }
                          }
                        }
                      }

                      dynamic "regex_match_statement" {
                        for_each = nt1.value.statement.regex_match_statement != null ? [nt1.value.statement.regex_match_statement] : []
                        iterator = rm2
                        content {
                          regex_string = rm2.value.regex_string
                          field_to_match {
                            dynamic "method" {
                              for_each = rm2.value.field_to_match.method ? [1] : []
                              content {}
                            }
                            dynamic "uri_path" {
                              for_each = rm2.value.field_to_match.uri_path ? [1] : []
                              content {}
                            }
                            dynamic "query_string" {
                              for_each = rm2.value.field_to_match.query_string ? [1] : []
                              content {}
                            }
                            dynamic "single_header" {
                              for_each = rm2.value.field_to_match.single_header != null ? [rm2.value.field_to_match.single_header] : []
                              content {
                                name = single_header.value
                              }
                            }
                          }
                          dynamic "text_transformation" {
                            for_each = [for i, t in rm2.value.text_transformations : { priority = i, type = t }]
                            iterator = rt2
                            content {
                              priority = rt2.value.priority
                              type     = rt2.value.type
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }

        dynamic "or_statement" {
          for_each = rule.value.statement.or_statement != null ? [rule.value.statement.or_statement] : []
          iterator = or0
          content {
            dynamic "statement" {
              for_each = or0.value.statements
              iterator = chor0
              content {
                dynamic "byte_match_statement" {
                  for_each = chor0.value.byte_match_statement != null ? [chor0.value.byte_match_statement] : []
                  iterator = bm1
                  content {
                    positional_constraint = bm1.value.positional_constraint
                    search_string         = bm1.value.search_string
                    field_to_match {
                      dynamic "method" {
                        for_each = bm1.value.field_to_match.method ? [1] : []
                        content {}
                      }
                      dynamic "uri_path" {
                        for_each = bm1.value.field_to_match.uri_path ? [1] : []
                        content {}
                      }
                      dynamic "query_string" {
                        for_each = bm1.value.field_to_match.query_string ? [1] : []
                        content {}
                      }
                      dynamic "single_header" {
                        for_each = bm1.value.field_to_match.single_header != null ? [bm1.value.field_to_match.single_header] : []
                        content {
                          name = single_header.value
                        }
                      }
                    }
                    dynamic "text_transformation" {
                      for_each = [for i, t in bm1.value.text_transformations : { priority = i, type = t }]
                      iterator = tt1
                      content {
                        priority = tt1.value.priority
                        type     = tt1.value.type
                      }
                    }
                  }
                }

                dynamic "regex_match_statement" {
                  for_each = chor0.value.regex_match_statement != null ? [chor0.value.regex_match_statement] : []
                  iterator = rm1
                  content {
                    regex_string = rm1.value.regex_string
                    field_to_match {
                      dynamic "method" {
                        for_each = rm1.value.field_to_match.method ? [1] : []
                        content {}
                      }
                      dynamic "uri_path" {
                        for_each = rm1.value.field_to_match.uri_path ? [1] : []
                        content {}
                      }
                      dynamic "query_string" {
                        for_each = rm1.value.field_to_match.query_string ? [1] : []
                        content {}
                      }
                      dynamic "single_header" {
                        for_each = rm1.value.field_to_match.single_header != null ? [rm1.value.field_to_match.single_header] : []
                        content {
                          name = single_header.value
                        }
                      }
                    }
                    dynamic "text_transformation" {
                      for_each = [for i, t in rm1.value.text_transformations : { priority = i, type = t }]
                      iterator = rt1
                      content {
                        priority = rt1.value.priority
                        type     = rt1.value.type
                      }
                    }
                  }
                }

                dynamic "not_statement" {
                  for_each = chor0.value.not_statement != null ? [chor0.value.not_statement] : []
                  iterator = nt1
                  content {
                    statement {
                      dynamic "byte_match_statement" {
                        for_each = nt1.value.statement.byte_match_statement != null ? [nt1.value.statement.byte_match_statement] : []
                        iterator = bm2
                        content {
                          positional_constraint = bm2.value.positional_constraint
                          search_string         = bm2.value.search_string
                          field_to_match {
                            dynamic "method" {
                              for_each = bm2.value.field_to_match.method ? [1] : []
                              content {}
                            }
                            dynamic "uri_path" {
                              for_each = bm2.value.field_to_match.uri_path ? [1] : []
                              content {}
                            }
                            dynamic "query_string" {
                              for_each = bm2.value.field_to_match.query_string ? [1] : []
                              content {}
                            }
                            dynamic "single_header" {
                              for_each = bm2.value.field_to_match.single_header != null ? [bm2.value.field_to_match.single_header] : []
                              content {
                                name = single_header.value
                              }
                            }
                          }
                          dynamic "text_transformation" {
                            for_each = [for i, t in bm2.value.text_transformations : { priority = i, type = t }]
                            iterator = tt2
                            content {
                              priority = tt2.value.priority
                              type     = tt2.value.type
                            }
                          }
                        }
                      }

                      dynamic "regex_match_statement" {
                        for_each = nt1.value.statement.regex_match_statement != null ? [nt1.value.statement.regex_match_statement] : []
                        iterator = rm2
                        content {
                          regex_string = rm2.value.regex_string
                          field_to_match {
                            dynamic "method" {
                              for_each = rm2.value.field_to_match.method ? [1] : []
                              content {}
                            }
                            dynamic "uri_path" {
                              for_each = rm2.value.field_to_match.uri_path ? [1] : []
                              content {}
                            }
                            dynamic "query_string" {
                              for_each = rm2.value.field_to_match.query_string ? [1] : []
                              content {}
                            }
                            dynamic "single_header" {
                              for_each = rm2.value.field_to_match.single_header != null ? [rm2.value.field_to_match.single_header] : []
                              content {
                                name = single_header.value
                              }
                            }
                          }
                          dynamic "text_transformation" {
                            for_each = [for i, t in rm2.value.text_transformations : { priority = i, type = t }]
                            iterator = rt2
                            content {
                              priority = rt2.value.priority
                              type     = rt2.value.type
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = rule.value.cloudwatch_metrics_enabled
        metric_name                = join("-", [var.client, var.project, var.environment, "rule", "log", rule.value.name])
        sampled_requests_enabled   = rule.value.sampled_requests_enabled
      }
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = each.value.cloudwatch_metrics_enabled
    metric_name                = join("-", [var.client, var.project, var.environment, "waf", "log", each.key])
    sampled_requests_enabled   = each.value.sampled_requests_enabled
  }

  tags = merge(
    { name = join("-", [var.client, var.project, var.environment, "waf", each.key]) },
    { application = each.key }
  )

  # Las combinaciones inválidas de statements (ver locals.tf) se rechazan en lugar de descartarse en silencio.
  lifecycle {
    precondition {
      condition     = length(local.waf_statement_errors) == 0
      error_message = "Statements inválidos en waf_config:\n${join("\n", local.waf_statement_errors)}"
    }
  }
}

# SOLO crear IP Sets si scope NO está vacío Y regla está habilitada
resource "aws_wafv2_ip_set" "ip_set" {
  provider = aws.project
  # El ciclo de vida del IP set NO depende de rule.enabled: se crea mientras
  # tenga direcciones. Así, deshabilitar la regla solo quita la referencia del
  # Web ACL sin destruir el IP set, evitando el WAFAssociatedItemException que
  # se produce por la carrera entre UpdateWebACL y DeleteIPSet.
  for_each = { for item in flatten([
    for waf_key, waf in var.waf_config : [
      for rule in waf.rules : {
        "application" : waf_key
        "scope" : waf.scope
        "rule_name" : rule.name
        "ip_set" : rule.statement.ip_set
      } if length(rule.statement.ip_set.addresses) > 0
    ]
  ]) : "${item.application}-${item.rule_name}" => item }

  name               = join("-", [var.client, var.project, var.environment, "ip", "set", each.value.rule_name])
  description        = each.value.ip_set.description
  scope              = each.value.scope
  ip_address_version = each.value.ip_set.ip_address_version
  addresses          = each.value.ip_set.addresses

  tags = merge(
    { name = join("-", [var.client, var.project, var.environment, "ip", "set", each.value.rule_name]) },
    { application = each.value.application }
  )

  # Si en algún cambio futuro el IP set sí debe reemplazarse, crear el nuevo
  # antes de destruir el viejo reduce la ventana de asociación con el Web ACL.
  lifecycle {
    create_before_destroy = true
  }
}

# SOLO crear Regex Patterns si NO es null Y regla está habilitada
resource "aws_wafv2_regex_pattern_set" "regex_pattern" {
  provider = aws.project
  for_each = { for item in flatten([
    for waf_key, waf in var.waf_config : [
      for rule in waf.rules : {
        "application" : waf_key
        "scope" : waf.scope
        "rule_name" : rule.name
        "regex_strings" : rule.statement.regex_pattern.regex_strings
      } if rule.statement.regex_pattern != null &&
      rule.enabled == true
    ]
  ]) : "${item.application}-${item.rule_name}" => item }

  name  = join("-", [var.client, var.project, var.environment, "pattern", each.value.rule_name])
  scope = each.value.scope

  dynamic "regular_expression" {
    for_each = each.value.regex_strings
    content {
      regex_string = regular_expression.value
    }
  }

  tags = merge(
    { name = join("-", [var.client, var.project, var.environment, "pattern", each.value.rule_name]) },
    { application = each.value.application }
  )
}

# OPCIONAL: logging del Web ACL. Solo se crea si 'logging' está definido en waf_config.
# El destino (CloudWatch Logs, S3 o Firehose) debe existir y su nombre debe empezar por "aws-waf-logs-".
# Para CloudWatch Logs el ARN NO debe terminar en ":*". Si el scope es CLOUDFRONT, el destino debe estar en us-east-1.
resource "aws_wafv2_web_acl_logging_configuration" "logging" {
  provider = aws.project
  for_each = { for k, waf in var.waf_config : k => waf.logging if waf.logging != null }

  resource_arn            = aws_wafv2_web_acl.waf[each.key].arn
  log_destination_configs = [each.value.log_destination_arn]

  # Campos sensibles que no deben quedar en los logs.
  dynamic "redacted_fields" {
    for_each = each.value.redacted_headers
    content {
      single_header {
        name = lower(redacted_fields.value)
      }
    }
  }
}

# OPCIONAL: asociación del Web ACL a recursos REGIONALES (stage de API Gateway REST, ALB, pool de Cognito, etc.).
# Para CloudFront NO se usa este recurso: el Web ACL se asigna con 'web_acl_id' en la distribución.
# La clave del mapa es una etiqueta estática (conocida en el plan); el valor es el ARN del recurso.
# Un recurso solo puede tener un Web ACL: no lo asocien también desde otro módulo.
resource "aws_wafv2_web_acl_association" "association" {
  provider = aws.project
  for_each = merge([
    for waf_key, waf in var.waf_config : {
      for label, arn in waf.associations : "${waf_key}/${label}" => {
        waf_key      = waf_key
        resource_arn = arn
      }
    }
  ]...)

  web_acl_arn  = aws_wafv2_web_acl.waf[each.value.waf_key].arn
  resource_arn = each.value.resource_arn
}
