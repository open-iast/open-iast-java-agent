package com.github.java.sec.openiast.triage;

/** Standard remediation text per sink kind — what a reviewer should tell the developer. */
final class Remediation {

  private Remediation() {}

  static String forSink(String sinkKind) {
    if (sinkKind == null) {
      return "Validate and encode the value before it reaches the sink.";
    }
    switch (sinkKind) {
      case "sql":
      case "hql":
      case "nosql":
        return "Use a parameterised query / prepared statement; never build the query from the value.";
      case "xss":
        return "HTML-encode the value on output (a context-aware encoder), and set a strict CSP.";
      case "command-execution":
        return "Do not pass the value to a shell; use an argument list and a fixed, allow-listed command.";
      case "path-traversal":
      case "file-write":
        return "Resolve the path and confirm it stays under the intended base directory before use.";
      case "template":
      case "el":
        return "Do not let user input choose template expressions; pass it as data, not as the template.";
      case "ldap":
        return "Escape the value per RFC 4515 before putting it in a filter, or use a safe builder.";
      case "ssrf":
        return "Allow-list destination hosts/schemes before connecting, and block link-local ranges.";
      case "redirect":
        return "Only redirect to a fixed allow-list of destinations, or resolve against a base URL.";
      case "deserialization":
        return "Use an allow-listed object-input filter; never deserialize attacker-controlled bytes.";
      case "idor":
        return "Authorise every object access: check that the caller owns the requested id before reading it.";
      case "xxe":
        return "Disable external entities on the parser (setFeature / setExpandEntityReferences(false)).";
      case "redos":
        return "Do not compile user input into a regular expression; if unavoidable, bound the input.";
      default:
        return "Validate and sanitise the value before it reaches the sink.";
    }
  }
}
