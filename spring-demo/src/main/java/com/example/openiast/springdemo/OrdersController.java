package com.example.openiast.springdemo;

import java.nio.charset.StandardCharsets;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

/**
 * The fixture's controller: the entry point a real Spring MVC application reaches a handler
 * through. Every parameter below is request data bound by Spring's own argument resolution, not
 * values this code reads out of the servlet request itself — that difference is the whole point
 * of the fixture: the base's servlet plugin sees the envelope, while a {@code @RequestParam}
 * value is the same object the container handed over.
 *
 * <p>Five routes cover the two sink families the fixture must prove and both outcomes:
 * {@code /search} reaches the SQL sink (fires); {@code /safe} maps the parsed id onto a constant
 * whitelist (silent); {@code /greet} reflects the bound name into the response writer (xss
 * fires); {@code /safe-greet} encodes the finished text before echoing it (silent); {@code /ping}
 * touches no request data (silent).
 */
@Controller
@RequestMapping("/orders")
public class OrdersController {

    /**
     * SQL injection: the bound parameter goes straight into the DAO's concatenated statement.
     *
     * @param id the request value, bound by Spring's argument resolver
     * @return the query's output
     */
    @GetMapping("/search")
    @ResponseBody
    public String search(@RequestParam(value = "id", required = false) String id) throws Exception {
        return OrdersDao.findOrder(id == null ? "" : id);
    }

    /** The only ids this route will query: a whitelist, so the attacker chooses a row, not text. */
    private static final String[] ALLOWED_IDS = {"42", "7"};

    /**
     * The negative route: the request value is bound as an {@code int} and used only as an index
     * into a constant list, so the DAO's statement carries a literal this class wrote. This is the
     * whitelist-sanitizer shape a security review accepts — attacker input decides <em>which</em>
     * row is read, never <em>what text</em> reaches the query.
     *
     * <p>Two neighbouring designs are deliberately NOT used here, because neither is a negative:
     * an escaping loop keeps attacker text inside the statement (the engine correctly follows the
     * filtered copy as tainted), and {@code String.valueOf(int)} of a parsed id re-renders a number
     * the attacker chose — the base registers a parsed number as request-derived on purpose
     * ({@code TaintPropagation.propagateNumber}), and it is right to do so.
     */
    @GetMapping("/safe")
    @ResponseBody
    public String safe(@RequestParam(value = "id", required = false) Integer id) throws Exception {
        int index = id == null ? 0 : Math.floorMod(id, ALLOWED_IDS.length);
        return OrdersDao.findOrder(ALLOWED_IDS[index]);
    }

    /**
     * Reflected XSS: the bound name is echoed back through the fixture's response writer unchanged.
     * The controller returns the writer's string, so Spring's own response path hands it to the
     * client with no encoding — the framework does not sanitise what a handler returns as
     * {@code String} unless a message converter's type says so.
     */
    @GetMapping("/greet")
    @ResponseBody
    public String greet(@RequestParam(value = "name", required = false) String name) {
        return ResponseWriter.write("hello, " + (name == null ? "" : name) + "!");
    }

    /**
     * The correctly-written neighbour of {@code /greet}: the value is encoded before echoing.
     *
     * <p>The encode must be the LAST step, on the text that actually goes out — the sanitiser's
     * tag is stamped on the value its method returns, so encoding one fragment and then
     * concatenating produces a fresh object that carries the source but not the proof of encoding.
     * (The servlet demo's /safe-greet has the same shape for the same reason.)
     */
    @GetMapping("/safe-greet")
    @ResponseBody
    public String safeGreet(@RequestParam(value = "name", required = false) String name) {
        String hello = "hello, " + (name == null ? "" : name) + "!";
        return ResponseWriter.write(HtmlEscaper.escape(hello));
    }

    /** A route that touches no request data at all: the finding-free baseline. */
    @GetMapping("/ping")
    @ResponseBody
    public String ping() {
        return new String("pong".getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8);
    }
}
