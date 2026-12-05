# Chequeos estructurales de los statements opcionales (regex_match, and, or, not, scope_down_statement).
# 'waf_statement_errors' es la lista de errores legibles; el Web ACL tiene una precondition que exige que esté vacía,
# de modo que nada de lo declarado se descarta en silencio. Todo se evalúa con condicionales/try (sin depender del
# cortocircuito de && y ||, que Terraform < 1.12 no hace).
locals {
  # Resumen numérico por regla: cuántos statements hay y cuántos campos/transformaciones tiene cada nodo del árbol.
  waf_rule_summaries = flatten([
    for k, waf in var.waf_config : [
      for r in waf.rules : {
        id        = "Web ACL '${k}', regla '${r.name}'"
        new_count = ((r.statement.regex_match_statement == null ? 0 : 1) + (r.statement.not_statement == null ? 0 : 1) + (r.statement.and_statement == null ? 0 : 1) + (r.statement.or_statement == null ? 0 : 1))
        legacy_count = (
          (length(r.statement.ip_set.addresses) > 0 ? 1 : 0) +
          (r.statement.managed_rule_group_statement.rule_name != "" ? 1 : 0) +
          (length(r.statement.sqli_match_statement.text_transformations) > 0 ? 1 : 0) +
          (length(r.statement.geo_match_statement.country_codes) > 0 ? 1 : 0) +
          (r.statement.rate_based_statement.limit > 0 ? 1 : 0) +
          (r.statement.byte_match_statement == null ? 0 : 1) +
          (r.statement.regex_pattern == null ? 0 : 1)
        )
        sd_set  = r.statement.rate_based_statement.scope_down_statement == null ? 0 : 1
        sd_uri  = length(r.statement.rate_based_statement.scope_down_uri_starts_with)
        sd_rate = r.statement.rate_based_statement.limit > 0 ? 1 : 0
        root = {
          kinds   = (try(r.statement.byte_match_statement, null) == null ? 0 : 1) + (try(r.statement.regex_match_statement, null) == null ? 0 : 1) + (try(r.statement.not_statement, null) == null ? 0 : 1) + (try(r.statement.and_statement, null) == null ? 0 : 1) + (try(r.statement.or_statement, null) == null ? 0 : 1)
          and_len = try(r.statement.and_statement, null) == null ? 99 : length(r.statement.and_statement.statements)
          or_len  = try(r.statement.or_statement, null) == null ? 99 : length(r.statement.or_statement.statements)
          bm_ftm  = try(r.statement.byte_match_statement, null) == null ? 1 : ((r.statement.byte_match_statement.field_to_match.method ? 1 : 0) + (r.statement.byte_match_statement.field_to_match.uri_path ? 1 : 0) + (r.statement.byte_match_statement.field_to_match.query_string ? 1 : 0) + (r.statement.byte_match_statement.field_to_match.single_header == null ? 0 : 1))
          rm_ftm  = try(r.statement.regex_match_statement, null) == null ? 1 : ((r.statement.regex_match_statement.field_to_match.method ? 1 : 0) + (r.statement.regex_match_statement.field_to_match.uri_path ? 1 : 0) + (r.statement.regex_match_statement.field_to_match.query_string ? 1 : 0) + (r.statement.regex_match_statement.field_to_match.single_header == null ? 0 : 1))
          bm_tt   = try(r.statement.byte_match_statement, null) == null ? 1 : length(r.statement.byte_match_statement.text_transformations)
          rm_tt   = try(r.statement.regex_match_statement, null) == null ? 1 : length(r.statement.regex_match_statement.text_transformations)
        }
        kids = concat(
          [for n in try([r.statement.not_statement.statement], []) : {
            kinds   = (try(n.byte_match_statement, null) == null ? 0 : 1) + (try(n.regex_match_statement, null) == null ? 0 : 1) + (try(n.not_statement, null) == null ? 0 : 1) + (try(n.and_statement, null) == null ? 0 : 1) + (try(n.or_statement, null) == null ? 0 : 1)
            and_len = try(n.and_statement, null) == null ? 99 : length(n.and_statement.statements)
            or_len  = try(n.or_statement, null) == null ? 99 : length(n.or_statement.statements)
            bm_ftm  = try(n.byte_match_statement, null) == null ? 1 : ((n.byte_match_statement.field_to_match.method ? 1 : 0) + (n.byte_match_statement.field_to_match.uri_path ? 1 : 0) + (n.byte_match_statement.field_to_match.query_string ? 1 : 0) + (n.byte_match_statement.field_to_match.single_header == null ? 0 : 1))
            rm_ftm  = try(n.regex_match_statement, null) == null ? 1 : ((n.regex_match_statement.field_to_match.method ? 1 : 0) + (n.regex_match_statement.field_to_match.uri_path ? 1 : 0) + (n.regex_match_statement.field_to_match.query_string ? 1 : 0) + (n.regex_match_statement.field_to_match.single_header == null ? 0 : 1))
            bm_tt   = try(n.byte_match_statement, null) == null ? 1 : length(n.byte_match_statement.text_transformations)
            rm_tt   = try(n.regex_match_statement, null) == null ? 1 : length(n.regex_match_statement.text_transformations)
          }],
          [for n in try(r.statement.and_statement.statements, []) : {
            kinds   = (try(n.byte_match_statement, null) == null ? 0 : 1) + (try(n.regex_match_statement, null) == null ? 0 : 1) + (try(n.not_statement, null) == null ? 0 : 1) + (try(n.and_statement, null) == null ? 0 : 1) + (try(n.or_statement, null) == null ? 0 : 1)
            and_len = try(n.and_statement, null) == null ? 99 : length(n.and_statement.statements)
            or_len  = try(n.or_statement, null) == null ? 99 : length(n.or_statement.statements)
            bm_ftm  = try(n.byte_match_statement, null) == null ? 1 : ((n.byte_match_statement.field_to_match.method ? 1 : 0) + (n.byte_match_statement.field_to_match.uri_path ? 1 : 0) + (n.byte_match_statement.field_to_match.query_string ? 1 : 0) + (n.byte_match_statement.field_to_match.single_header == null ? 0 : 1))
            rm_ftm  = try(n.regex_match_statement, null) == null ? 1 : ((n.regex_match_statement.field_to_match.method ? 1 : 0) + (n.regex_match_statement.field_to_match.uri_path ? 1 : 0) + (n.regex_match_statement.field_to_match.query_string ? 1 : 0) + (n.regex_match_statement.field_to_match.single_header == null ? 0 : 1))
            bm_tt   = try(n.byte_match_statement, null) == null ? 1 : length(n.byte_match_statement.text_transformations)
            rm_tt   = try(n.regex_match_statement, null) == null ? 1 : length(n.regex_match_statement.text_transformations)
          }],
          [for n in try(r.statement.or_statement.statements, []) : {
            kinds   = (try(n.byte_match_statement, null) == null ? 0 : 1) + (try(n.regex_match_statement, null) == null ? 0 : 1) + (try(n.not_statement, null) == null ? 0 : 1) + (try(n.and_statement, null) == null ? 0 : 1) + (try(n.or_statement, null) == null ? 0 : 1)
            and_len = try(n.and_statement, null) == null ? 99 : length(n.and_statement.statements)
            or_len  = try(n.or_statement, null) == null ? 99 : length(n.or_statement.statements)
            bm_ftm  = try(n.byte_match_statement, null) == null ? 1 : ((n.byte_match_statement.field_to_match.method ? 1 : 0) + (n.byte_match_statement.field_to_match.uri_path ? 1 : 0) + (n.byte_match_statement.field_to_match.query_string ? 1 : 0) + (n.byte_match_statement.field_to_match.single_header == null ? 0 : 1))
            rm_ftm  = try(n.regex_match_statement, null) == null ? 1 : ((n.regex_match_statement.field_to_match.method ? 1 : 0) + (n.regex_match_statement.field_to_match.uri_path ? 1 : 0) + (n.regex_match_statement.field_to_match.query_string ? 1 : 0) + (n.regex_match_statement.field_to_match.single_header == null ? 0 : 1))
            bm_tt   = try(n.byte_match_statement, null) == null ? 1 : length(n.byte_match_statement.text_transformations)
            rm_tt   = try(n.regex_match_statement, null) == null ? 1 : length(n.regex_match_statement.text_transformations)
          }],
          flatten([for n in try(r.statement.and_statement.statements, []) : [for m in try([n.not_statement.statement], []) : {
            kinds   = (try(m.byte_match_statement, null) == null ? 0 : 1) + (try(m.regex_match_statement, null) == null ? 0 : 1) + (try(m.not_statement, null) == null ? 0 : 1) + (try(m.and_statement, null) == null ? 0 : 1) + (try(m.or_statement, null) == null ? 0 : 1)
            and_len = try(m.and_statement, null) == null ? 99 : length(m.and_statement.statements)
            or_len  = try(m.or_statement, null) == null ? 99 : length(m.or_statement.statements)
            bm_ftm  = try(m.byte_match_statement, null) == null ? 1 : ((m.byte_match_statement.field_to_match.method ? 1 : 0) + (m.byte_match_statement.field_to_match.uri_path ? 1 : 0) + (m.byte_match_statement.field_to_match.query_string ? 1 : 0) + (m.byte_match_statement.field_to_match.single_header == null ? 0 : 1))
            rm_ftm  = try(m.regex_match_statement, null) == null ? 1 : ((m.regex_match_statement.field_to_match.method ? 1 : 0) + (m.regex_match_statement.field_to_match.uri_path ? 1 : 0) + (m.regex_match_statement.field_to_match.query_string ? 1 : 0) + (m.regex_match_statement.field_to_match.single_header == null ? 0 : 1))
            bm_tt   = try(m.byte_match_statement, null) == null ? 1 : length(m.byte_match_statement.text_transformations)
            rm_tt   = try(m.regex_match_statement, null) == null ? 1 : length(m.regex_match_statement.text_transformations)
          }]]),
          flatten([for n in try(r.statement.or_statement.statements, []) : [for m in try([n.not_statement.statement], []) : {
            kinds   = (try(m.byte_match_statement, null) == null ? 0 : 1) + (try(m.regex_match_statement, null) == null ? 0 : 1) + (try(m.not_statement, null) == null ? 0 : 1) + (try(m.and_statement, null) == null ? 0 : 1) + (try(m.or_statement, null) == null ? 0 : 1)
            and_len = try(m.and_statement, null) == null ? 99 : length(m.and_statement.statements)
            or_len  = try(m.or_statement, null) == null ? 99 : length(m.or_statement.statements)
            bm_ftm  = try(m.byte_match_statement, null) == null ? 1 : ((m.byte_match_statement.field_to_match.method ? 1 : 0) + (m.byte_match_statement.field_to_match.uri_path ? 1 : 0) + (m.byte_match_statement.field_to_match.query_string ? 1 : 0) + (m.byte_match_statement.field_to_match.single_header == null ? 0 : 1))
            rm_ftm  = try(m.regex_match_statement, null) == null ? 1 : ((m.regex_match_statement.field_to_match.method ? 1 : 0) + (m.regex_match_statement.field_to_match.uri_path ? 1 : 0) + (m.regex_match_statement.field_to_match.query_string ? 1 : 0) + (m.regex_match_statement.field_to_match.single_header == null ? 0 : 1))
            bm_tt   = try(m.byte_match_statement, null) == null ? 1 : length(m.byte_match_statement.text_transformations)
            rm_tt   = try(m.regex_match_statement, null) == null ? 1 : length(m.regex_match_statement.text_transformations)
          }]]),
        )
        sd_root = [for n in r.statement.rate_based_statement.scope_down_statement == null ? [] : [r.statement.rate_based_statement.scope_down_statement] : {
          kinds   = (try(n.byte_match_statement, null) == null ? 0 : 1) + (try(n.regex_match_statement, null) == null ? 0 : 1) + (try(n.not_statement, null) == null ? 0 : 1) + (try(n.and_statement, null) == null ? 0 : 1) + (try(n.or_statement, null) == null ? 0 : 1)
          and_len = try(n.and_statement, null) == null ? 99 : length(n.and_statement.statements)
          or_len  = try(n.or_statement, null) == null ? 99 : length(n.or_statement.statements)
          bm_ftm  = try(n.byte_match_statement, null) == null ? 1 : ((n.byte_match_statement.field_to_match.method ? 1 : 0) + (n.byte_match_statement.field_to_match.uri_path ? 1 : 0) + (n.byte_match_statement.field_to_match.query_string ? 1 : 0) + (n.byte_match_statement.field_to_match.single_header == null ? 0 : 1))
          rm_ftm  = try(n.regex_match_statement, null) == null ? 1 : ((n.regex_match_statement.field_to_match.method ? 1 : 0) + (n.regex_match_statement.field_to_match.uri_path ? 1 : 0) + (n.regex_match_statement.field_to_match.query_string ? 1 : 0) + (n.regex_match_statement.field_to_match.single_header == null ? 0 : 1))
          bm_tt   = try(n.byte_match_statement, null) == null ? 1 : length(n.byte_match_statement.text_transformations)
          rm_tt   = try(n.regex_match_statement, null) == null ? 1 : length(n.regex_match_statement.text_transformations)
        }]
        sd_kids = concat(
          [for n in try([r.statement.rate_based_statement.scope_down_statement.not_statement.statement], []) : {
            kinds   = (try(n.byte_match_statement, null) == null ? 0 : 1) + (try(n.regex_match_statement, null) == null ? 0 : 1) + (try(n.not_statement, null) == null ? 0 : 1) + (try(n.and_statement, null) == null ? 0 : 1) + (try(n.or_statement, null) == null ? 0 : 1)
            and_len = try(n.and_statement, null) == null ? 99 : length(n.and_statement.statements)
            or_len  = try(n.or_statement, null) == null ? 99 : length(n.or_statement.statements)
            bm_ftm  = try(n.byte_match_statement, null) == null ? 1 : ((n.byte_match_statement.field_to_match.method ? 1 : 0) + (n.byte_match_statement.field_to_match.uri_path ? 1 : 0) + (n.byte_match_statement.field_to_match.query_string ? 1 : 0) + (n.byte_match_statement.field_to_match.single_header == null ? 0 : 1))
            rm_ftm  = try(n.regex_match_statement, null) == null ? 1 : ((n.regex_match_statement.field_to_match.method ? 1 : 0) + (n.regex_match_statement.field_to_match.uri_path ? 1 : 0) + (n.regex_match_statement.field_to_match.query_string ? 1 : 0) + (n.regex_match_statement.field_to_match.single_header == null ? 0 : 1))
            bm_tt   = try(n.byte_match_statement, null) == null ? 1 : length(n.byte_match_statement.text_transformations)
            rm_tt   = try(n.regex_match_statement, null) == null ? 1 : length(n.regex_match_statement.text_transformations)
          }],
          [for n in try(r.statement.rate_based_statement.scope_down_statement.and_statement.statements, []) : {
            kinds   = (try(n.byte_match_statement, null) == null ? 0 : 1) + (try(n.regex_match_statement, null) == null ? 0 : 1) + (try(n.not_statement, null) == null ? 0 : 1) + (try(n.and_statement, null) == null ? 0 : 1) + (try(n.or_statement, null) == null ? 0 : 1)
            and_len = try(n.and_statement, null) == null ? 99 : length(n.and_statement.statements)
            or_len  = try(n.or_statement, null) == null ? 99 : length(n.or_statement.statements)
            bm_ftm  = try(n.byte_match_statement, null) == null ? 1 : ((n.byte_match_statement.field_to_match.method ? 1 : 0) + (n.byte_match_statement.field_to_match.uri_path ? 1 : 0) + (n.byte_match_statement.field_to_match.query_string ? 1 : 0) + (n.byte_match_statement.field_to_match.single_header == null ? 0 : 1))
            rm_ftm  = try(n.regex_match_statement, null) == null ? 1 : ((n.regex_match_statement.field_to_match.method ? 1 : 0) + (n.regex_match_statement.field_to_match.uri_path ? 1 : 0) + (n.regex_match_statement.field_to_match.query_string ? 1 : 0) + (n.regex_match_statement.field_to_match.single_header == null ? 0 : 1))
            bm_tt   = try(n.byte_match_statement, null) == null ? 1 : length(n.byte_match_statement.text_transformations)
            rm_tt   = try(n.regex_match_statement, null) == null ? 1 : length(n.regex_match_statement.text_transformations)
          }],
          [for n in try(r.statement.rate_based_statement.scope_down_statement.or_statement.statements, []) : {
            kinds   = (try(n.byte_match_statement, null) == null ? 0 : 1) + (try(n.regex_match_statement, null) == null ? 0 : 1) + (try(n.not_statement, null) == null ? 0 : 1) + (try(n.and_statement, null) == null ? 0 : 1) + (try(n.or_statement, null) == null ? 0 : 1)
            and_len = try(n.and_statement, null) == null ? 99 : length(n.and_statement.statements)
            or_len  = try(n.or_statement, null) == null ? 99 : length(n.or_statement.statements)
            bm_ftm  = try(n.byte_match_statement, null) == null ? 1 : ((n.byte_match_statement.field_to_match.method ? 1 : 0) + (n.byte_match_statement.field_to_match.uri_path ? 1 : 0) + (n.byte_match_statement.field_to_match.query_string ? 1 : 0) + (n.byte_match_statement.field_to_match.single_header == null ? 0 : 1))
            rm_ftm  = try(n.regex_match_statement, null) == null ? 1 : ((n.regex_match_statement.field_to_match.method ? 1 : 0) + (n.regex_match_statement.field_to_match.uri_path ? 1 : 0) + (n.regex_match_statement.field_to_match.query_string ? 1 : 0) + (n.regex_match_statement.field_to_match.single_header == null ? 0 : 1))
            bm_tt   = try(n.byte_match_statement, null) == null ? 1 : length(n.byte_match_statement.text_transformations)
            rm_tt   = try(n.regex_match_statement, null) == null ? 1 : length(n.regex_match_statement.text_transformations)
          }],
          flatten([for n in try(r.statement.rate_based_statement.scope_down_statement.and_statement.statements, []) : [for m in try([n.not_statement.statement], []) : {
            kinds   = (try(m.byte_match_statement, null) == null ? 0 : 1) + (try(m.regex_match_statement, null) == null ? 0 : 1) + (try(m.not_statement, null) == null ? 0 : 1) + (try(m.and_statement, null) == null ? 0 : 1) + (try(m.or_statement, null) == null ? 0 : 1)
            and_len = try(m.and_statement, null) == null ? 99 : length(m.and_statement.statements)
            or_len  = try(m.or_statement, null) == null ? 99 : length(m.or_statement.statements)
            bm_ftm  = try(m.byte_match_statement, null) == null ? 1 : ((m.byte_match_statement.field_to_match.method ? 1 : 0) + (m.byte_match_statement.field_to_match.uri_path ? 1 : 0) + (m.byte_match_statement.field_to_match.query_string ? 1 : 0) + (m.byte_match_statement.field_to_match.single_header == null ? 0 : 1))
            rm_ftm  = try(m.regex_match_statement, null) == null ? 1 : ((m.regex_match_statement.field_to_match.method ? 1 : 0) + (m.regex_match_statement.field_to_match.uri_path ? 1 : 0) + (m.regex_match_statement.field_to_match.query_string ? 1 : 0) + (m.regex_match_statement.field_to_match.single_header == null ? 0 : 1))
            bm_tt   = try(m.byte_match_statement, null) == null ? 1 : length(m.byte_match_statement.text_transformations)
            rm_tt   = try(m.regex_match_statement, null) == null ? 1 : length(m.regex_match_statement.text_transformations)
          }]]),
          flatten([for n in try(r.statement.rate_based_statement.scope_down_statement.or_statement.statements, []) : [for m in try([n.not_statement.statement], []) : {
            kinds   = (try(m.byte_match_statement, null) == null ? 0 : 1) + (try(m.regex_match_statement, null) == null ? 0 : 1) + (try(m.not_statement, null) == null ? 0 : 1) + (try(m.and_statement, null) == null ? 0 : 1) + (try(m.or_statement, null) == null ? 0 : 1)
            and_len = try(m.and_statement, null) == null ? 99 : length(m.and_statement.statements)
            or_len  = try(m.or_statement, null) == null ? 99 : length(m.or_statement.statements)
            bm_ftm  = try(m.byte_match_statement, null) == null ? 1 : ((m.byte_match_statement.field_to_match.method ? 1 : 0) + (m.byte_match_statement.field_to_match.uri_path ? 1 : 0) + (m.byte_match_statement.field_to_match.query_string ? 1 : 0) + (m.byte_match_statement.field_to_match.single_header == null ? 0 : 1))
            rm_ftm  = try(m.regex_match_statement, null) == null ? 1 : ((m.regex_match_statement.field_to_match.method ? 1 : 0) + (m.regex_match_statement.field_to_match.uri_path ? 1 : 0) + (m.regex_match_statement.field_to_match.query_string ? 1 : 0) + (m.regex_match_statement.field_to_match.single_header == null ? 0 : 1))
            bm_tt   = try(m.byte_match_statement, null) == null ? 1 : length(m.byte_match_statement.text_transformations)
            rm_tt   = try(m.regex_match_statement, null) == null ? 1 : length(m.regex_match_statement.text_transformations)
          }]]),
        )
      }
    ]
  ])

  waf_statement_errors = compact(flatten([
    for s in local.waf_rule_summaries : concat(
      [s.new_count > 0 && s.new_count + s.legacy_count != 1 ? "${s.id}: regex_match_statement, and_statement, or_statement y not_statement no se pueden combinar con otro statement (una regla tiene un solo statement)." : ""],
      [s.sd_set == 1 && s.sd_uri > 0 ? "${s.id}: scope_down_statement no se puede combinar con scope_down_uri_starts_with." : ""],
      [s.sd_set == 1 && s.sd_rate == 0 ? "${s.id}: scope_down_statement requiere rate_based_statement.limit > 0 (si no, se ignoraría)." : ""],
      [s.root.and_len < 2 ? "${s.id}: and_statement requiere al menos 2 statements." : ""],
      [s.root.or_len < 2 ? "${s.id}: or_statement requiere al menos 2 statements." : ""],
      [s.root.bm_ftm != 1 ? "${s.id}: byte_match_statement.field_to_match debe definir exactamente uno de single_header, method, uri_path, query_string." : ""],
      [s.root.rm_ftm != 1 ? "${s.id}: regex_match_statement.field_to_match debe definir exactamente uno de single_header, method, uri_path, query_string." : ""],
      [s.root.rm_tt == 0 ? "${s.id}: regex_match_statement.text_transformations no puede estar vacío." : ""],
      flatten([for n in concat(s.kids, s.sd_root, s.sd_kids) : [
        n.kinds != 1 ? "${s.id}: cada statement anidado (hijo de and/or/not o scope_down_statement) debe definir exactamente un tipo de statement." : "",
        n.and_len < 2 ? "${s.id}: and_statement requiere al menos 2 statements." : "",
        n.or_len < 2 ? "${s.id}: or_statement requiere al menos 2 statements." : "",
        n.bm_ftm != 1 ? "${s.id}: byte_match_statement.field_to_match debe definir exactamente uno de single_header, method, uri_path, query_string." : "",
        n.rm_ftm != 1 ? "${s.id}: regex_match_statement.field_to_match debe definir exactamente uno de single_header, method, uri_path, query_string." : "",
        n.bm_tt == 0 ? "${s.id}: byte_match_statement.text_transformations no puede estar vacío." : "",
        n.rm_tt == 0 ? "${s.id}: regex_match_statement.text_transformations no puede estar vacío." : "",
      ]]),
    )
  ]))
}
