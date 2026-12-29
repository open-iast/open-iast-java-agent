package com.example.openiast.springdemo;

import java.nio.charset.StandardCharsets;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.HtmlUtils;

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
 *
 * <p>Four more routes prove the <em>default rule pack</em> ({@code config/default-rules.yml}) on
 * the framework methods it names, without the fixture's private writer or encoder:
 * {@code /direct} returns an attacker-carried body through Spring's own message converter
 * (xss fires); {@code /direct-safe} encodes the finished text with Spring's {@code HtmlUtils}
 * before returning it (silent); {@code /fetch} hands the request value to {@code RestTemplate}
 * as the URL (ssrf fires) and {@code /fetch-safe} resolves it against a constant host after the
 * checks {@link SafeUrlGuard} makes (silent).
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

    /**
     * Reflected XSS through framework code only: the handler returns a {@code @ResponseBody}
     * {@code String}, and Spring's {@code RequestResponseBodyMethodProcessor} writes it out with
     * the message converter the default pack names. No fixture helper is involved, so a finding
     * here is the default pack's own claim being proven.
     */
    @GetMapping("/direct")
    @ResponseBody
    public String direct(@RequestParam(value = "name", required = false) String name) {
        return "hello, " + (name == null ? "" : name) + "!";
    }

    /**
     * The correctly-written neighbour of {@code /direct}: Spring's own {@code HtmlUtils} encodes
     * the finished text as the last step, so the value handed to the converter carries the
     * encoding tag and the default pack's xss sink stays silent.
     *
     * <p>Encoding {@code "hello, " + name + "!"} whole — rather than encoding the name and
     * concatenating — is what makes the tag land on the object the sink sees.
     */
    @GetMapping("/direct-safe")
    @ResponseBody
    public String directSafe(@RequestParam(value = "name", required = false) String name) {
        return HtmlUtils.htmlEscape("hello, " + (name == null ? "" : name) + "!");
    }

    /**
     * Server-side request forgery: the request value IS the URL {@code RestTemplate} fetches, so
     * whatever host the caller names is the host this server connects to. The exception path is
     * deliberate — a failed connection has still received the attacker's URL.
     *
     * <p>Every successful fetch is local (the fixture only ever points at itself); the response
     * body is the fetched text truncated to a fixed prefix so the route cannot be turned into a
     * proxy for large responses.
     */
    @GetMapping("/fetch")
    @ResponseBody
    public String fetch(@RequestParam(value = "url", required = false) String url) {
        if (url == null || url.isEmpty()) {
            return "";
        }
        try {
            String body = new RestTemplate().getForObject(url, String.class);
            if (body == null) {
                return "";
            }
            return body.length() <= 64 ? body : body.substring(0, 64);
        } catch (org.springframework.web.client.RestClientException | IllegalArgumentException notFetchable) {
            return "unreachable";
        }
    }

    /**
     * The correctly-written neighbour of {@code /fetch}: the only URL this route will call is one
     * on the fixture's own origin. {@link SafeUrlGuard#localUrl} performs the check and returns the
     * constant string the call uses, so the URL at the sink is text this class wrote — a whitelist,
     * not a filter over attacker text.
     */
    @GetMapping("/fetch-safe")
    @ResponseBody
    public String fetchSafe(@RequestParam(value = "url", required = false) String url) {
        String target = SafeUrlGuard.localUrl(url);
        if (target == null) {
            return "rejected";
        }
        try {
            String body = new RestTemplate().getForObject(target, String.class);
            return body == null ? "" : "ok";
        } catch (org.springframework.web.client.RestClientException | IllegalArgumentException notFetchable) {
            return "unreachable";
        }
    }
}
