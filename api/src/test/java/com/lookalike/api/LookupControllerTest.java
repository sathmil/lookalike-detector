package com.lookalike.api;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

/** Sends fake requests to the controller. The database is faked, so these run offline. */
@WebMvcTest(LookupController.class)
class LookupControllerTest {

    @Autowired MockMvc mvc;
    @MockitoBean FlagRepository flags;

    private ResultActions lookup(String json) throws Exception {
        return mvc.perform(post("/v1/lookup").contentType(MediaType.APPLICATION_JSON).content(json));
    }

    @Test
    void returnsTheReasonsForAFlaggedName() throws Exception {
        when(flags.find("paypal-login.com")).thenReturn(new Verdict(true, "paypal-login.com", 0.9,
                List.of(new Verdict.Reason("paypal", "brand and phishy word"))));
        lookup("{\"hostname\": \"PayPal-Login.com\"}")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.flagged").value(true))
                .andExpect(jsonPath("$.reasons[0].brand").value("paypal"));
    }

    @Test
    void badInputIs400AndNeverReachesTheDatabase() throws Exception {
        lookup("{\"hostname\": \"https://example.com/page\"}").andExpect(status().isBadRequest());
        lookup("{}").andExpect(status().isBadRequest());
        lookup("not json").andExpect(status().isBadRequest());
        verify(flags, never()).find(anyString());
    }

    @Test
    void databaseDownIs503() throws Exception {
        when(flags.find(anyString())).thenThrow(new DataAccessResourceFailureException("down"));
        doThrow(new DataAccessResourceFailureException("down")).when(flags).ping();
        lookup("{\"hostname\": \"example.com\"}").andExpect(status().isServiceUnavailable());
        mvc.perform(get("/health")).andExpect(status().isServiceUnavailable());
    }
}