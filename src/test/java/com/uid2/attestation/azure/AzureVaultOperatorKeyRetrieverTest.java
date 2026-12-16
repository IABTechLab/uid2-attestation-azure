package com.uid2.attestation.azure;

import com.azure.core.exception.HttpResponseException;
import com.azure.core.exception.ResourceNotFoundException;
import com.azure.core.http.HttpResponse;
import com.azure.identity.CredentialUnavailableException;
import com.azure.security.keyvault.secrets.SecretClient;
import com.azure.security.keyvault.secrets.SecretClientBuilder;
import com.uid2.enclave.OperatorKeyRetrievalException;
import com.uid2.enclave.OperatorKeyRetrievalException.Reason;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.mockito.Mockito.*;

public class AzureVaultOperatorKeyRetrieverTest {
    @Test
    public void classifiesKeyRetrievalFailures() {
        assertFailure(new ResourceNotFoundException("missing", null), Reason.NOT_FOUND);
        assertFailure(new CredentialUnavailableException("no identity"), Reason.PERMISSION_DENIED);
        assertFailure(httpError(403), Reason.PERMISSION_DENIED);
    }

    @Test
    public void preservesServerError() {
        var error = httpError(500);
        assertSame(error, retrieveFailure(error));
    }

    private static HttpResponseException httpError(int status) {
        var response = mock(HttpResponse.class);
        when(response.getStatusCode()).thenReturn(status);
        return new HttpResponseException("request failed", response);
    }

    private static void assertFailure(HttpResponseException error, Reason reason) {
        var failure = (OperatorKeyRetrievalException) retrieveFailure(error);
        assertEquals(reason, failure.getReason());
        assertEquals(error.getMessage(), failure.getMessage());
        assertSame(error, failure.getCause());
    }

    private static RuntimeException retrieveFailure(HttpResponseException error) {
        var client = mock(SecretClient.class);
        when(client.getSecret("key")).thenThrow(error);
        try (var ignored = mockConstruction(SecretClientBuilder.class, withSettings().defaultAnswer(RETURNS_SELF),
                (builder, context) -> when(builder.buildClient()).thenReturn(client))) {
            return assertThrows(RuntimeException.class, new AzureVaultOperatorKeyRetriever("vault", "key")::retrieve);
        }
    }
}
