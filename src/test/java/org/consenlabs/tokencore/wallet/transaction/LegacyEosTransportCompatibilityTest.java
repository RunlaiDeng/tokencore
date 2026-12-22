package org.consenlabs.tokencore.wallet.transaction;

import java.io.IOException;
import io.eblock.eos4j.Rpc;
import io.eblock.eos4j.api.service.RpcService;
import io.eblock.eos4j.api.vo.ChainInfo;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.ResponseBody;
import org.junit.jupiter.api.Test;
import retrofit2.Retrofit;
import retrofit2.converter.jackson.JacksonConverterFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class LegacyEosTransportCompatibilityTest {
    @Test
    void keepsLegacyEosRpcConstructionAndMockedReadOnlyResponseCompatibleOnPatchedClient() throws IOException {
        // Invalid reserved hostname plus a local interceptor: not a connection, TLS bypass, or CVE reproduction.
        String endpoint = "https://tokencore-fixture.invalid/";
        assertNotNull(new Rpc(endpoint));
        OkHttpClient client = new OkHttpClient.Builder().addInterceptor(chain -> {
            assertEquals("/v1/chain/get_info", chain.request().url().encodedPath());
            assertEquals("GET", chain.request().method());
            return new okhttp3.Response.Builder().request(chain.request())
                    .protocol(Protocol.HTTP_1_1).code(200).message("Fixture")
                    .body(ResponseBody.create(MediaType.parse("application/json"), "{\"chain_id\":\"fixture-chain\"}"))
                    .build();
        }).build();
        RpcService service = new Retrofit.Builder().baseUrl(endpoint).client(client)
                .addConverterFactory(JacksonConverterFactory.create()).build().create(RpcService.class);
        ChainInfo response = service.getChainInfo().execute().body();
        assertNotNull(response);
        assertEquals("fixture-chain", response.getChainId());
    }

    @Test
    void doesNotExposeObsoleteBitcoinjBip70HttpTransport() {
        assertThrows(ClassNotFoundException.class, () -> Class.forName("com.squareup.okhttp.OkHttpClient"));
    }
}
