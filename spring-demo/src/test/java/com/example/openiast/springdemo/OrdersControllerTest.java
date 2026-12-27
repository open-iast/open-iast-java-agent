package com.example.openiast.springdemo;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Route-shape test for the fixture: every route's handler does what its javadoc claims, with no
 * agent involved.
 *
 * <p>Why this exists next to the agent smoke ({@code scripts/ci/spring-demo-smoke.sh}): the
 * assertions that matter in the smoke are "--- the encoded neighbour must be silent ---" and
 * "--- whitelisted route must be silent ---", and a refactor can make the fixture stop encoding
 * the text it echoes (a sanitiser that runs before a concatenation stamps the fragment, not the
 * text) while the smoke only reports a finding. This test fails first, in {@code mvn install},
 * and says why. The smoke asserts the agent's behaviour; this asserts the application's shape.
 */
class OrdersControllerTest {

    private static MockMvc mockMvc() {
        // The DAO's schema lives in an in-memory H2 that only exists where it was bootstrapped, so
        // every test context must bootstrap it (main() does the same before Tomcat starts).
        try {
            OrdersDao.bootstrap();
        } catch (java.sql.SQLException e) {
            throw new IllegalStateException("the fixture's H2 schema could not be created", e);
        }
        AnnotationConfigWebApplicationContext context = new AnnotationConfigWebApplicationContext();
        context.register(SpringAppConfig.class);
        context.setServletContext(
            new org.springframework.mock.web.MockServletContext());
        context.refresh();
        return MockMvcBuilders.webAppContextSetup(context).build();
    }

    @Test
    @DisplayName("an unencoded reflection keeps the script verbatim, which is what the xss sink must see")
    void greetReflectsTheScriptUnchanged() throws Exception {
        MvcResult result = mockMvc()
            .perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                .get("/orders/greet").param("name", "<script>alert(1)</script>"))
            .andReturn();
        assertEquals("hello, <script>alert(1)</script>!", result.getResponse().getContentAsString());
    }

    @Test
    @DisplayName("/safe-greet encodes the LAST text it emits, not a fragment of it")
    void safeGreetEncodesTheFinishedText() throws Exception {
        MvcResult result = mockMvc()
            .perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                .get("/orders/safe-greet").param("name", "<script>alert(1)</script>"))
            .andReturn();
        String body = result.getResponse().getContentAsString();
        assertTrue(body.contains("&lt;script&gt;"), "the script must be encoded, body was: " + body);
        assertTrue(!body.contains("<script>"), "no raw tag may survive, body was: " + body);
        // The sanitiser's return value is the WHOLE string handed to the writer: the smoke's
        // silence depends on this, since the tag is stamped on that one object.
        assertEquals("hello, &lt;script&gt;alert(1)&lt;/script&gt;!", body);
    }

    @Test
    @DisplayName("/safe queries only a whitelisted row whatever id the caller sends")
    void safeQueriesAConstant() throws Exception {
        // The whitelist has two entries: "42" (row 'book') and "7" (no row, so an empty result).
        // Both are legitimate outcomes; what must never happen is caller text reaching the query.
        for (String id : new String[] {"42", "1", "-7", "999999"}) {
            MvcResult result = mockMvc()
                .perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                    .get("/orders/safe").param("id", id))
                .andReturn();
            String body = result.getResponse().getContentAsString();
            assertEquals(200, result.getResponse().getStatus(), "id=" + id + " threw instead of answering");
            assertTrue(body.equals("book\n") || body.isEmpty(),
                "id=" + id + " read a row outside ALLOWED_IDS; body was: " + body);
            assertTrue(!body.contains(id), "id=" + id + " reached the statement; body was: " + body);
        }
    }
}
