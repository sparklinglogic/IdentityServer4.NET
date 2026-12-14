// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.


using System.Buffers.Text;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using Shouldly;
using Duende.IdentityModel;
using Duende.IdentityModel.Client;
using IdentityServer.IntegrationTests.Clients.Setup;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Hosting;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Xunit;

namespace IdentityServer.IntegrationTests.Clients
{
    public class ClientCredentialsClient: IAsyncLifetime
    {
        private const string TokenEndpoint = "https://server/connect/token";

        private HttpClient _client;
        private IHost _host;

        public async ValueTask DisposeAsync()
        {
            await _host.StopAsync();
            _host.Dispose();
        }

        public async ValueTask InitializeAsync()
        {
            _host = new HostBuilder()
                .ConfigureWebHost(webHostBuilder =>
                {
                    webHostBuilder
                        .UseTestServer() // If using TestServer
                        //.UseContentRoot(Directory.GetCurrentDirectory())
                        .UseStartup<Startup>();
                    //.UseKestrel();
                })
                .Build();
            await _host.StartAsync();

            var server = _host.GetTestServer();

            _client = server.CreateClient();
        }

        [Fact]
        public async Task Invalid_endpoint_should_return_404()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint + "invalid",
                ClientId = "client",
                ClientSecret = "secret",
                Scope = "api1"
            });

            response.IsError.ShouldBe(true);
            response.ErrorType.ShouldBe(ResponseErrorType.Http);
            response.Error.ShouldBe("Not Found");
            response.HttpStatusCode.ShouldBe(HttpStatusCode.NotFound);
        }

        [Fact]
        public async Task Valid_request_single_audience_should_return_expected_payload()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "client",
                ClientSecret = "secret",
                Scope = "api1"
            });

            response.IsError.ShouldBe(false);
            response.ExpiresIn.ShouldBe(3600);
            response.TokenType.ShouldBe("Bearer");
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldBeNull();

            var payload = GetPayload(response);

            payload.Count().ShouldBe(8);
            payload.ShouldContainKeyAndValue("iss", "https://idsvr4");
            payload.ShouldContainKeyAndValue("client_id", "client");
            payload.Keys.ShouldContain("jti");
            payload.Keys.ShouldContain("iat");
            
            payload["aud"].ShouldBe("api");

            var scopes = payload["scope"] as JArray;
            scopes.First().ToString().ShouldBe("api1");
        }

        [Fact]
        public async Task Valid_request_multiple_audiences_should_return_expected_payload()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "client",
                ClientSecret = "secret",
                Scope = "api1 other_api"
            });

            response.IsError.ShouldBe(false);
            response.ExpiresIn.ShouldBe(3600);
            response.TokenType.ShouldBe("Bearer");
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldBeNull();

            var payload = GetPayload(response);

            payload.Count().ShouldBe(8);
            payload.ShouldContainKeyAndValue("iss", "https://idsvr4");
            payload.ShouldContainKeyAndValue("client_id", "client");
            payload.Keys.ShouldContain("jti");
            payload.Keys.ShouldContain("iat");

            var audiences = ((JArray)payload["aud"]).Select(x => x.ToString());
            audiences.Count().ShouldBe(2);
            audiences.ShouldContain("api");
            audiences.ShouldContain("other_api");

            var scopes = payload["scope"] as JArray;
            scopes.First().ToString().ShouldBe("api1");
        }

        [Fact]
        public async Task Valid_request_with_confirmation_should_return_expected_payload()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "client.cnf",
                ClientSecret = "foo",
                Scope = "api1"
            });

            response.IsError.ShouldBe(false);
            response.ExpiresIn.ShouldBe(3600);
            response.TokenType.ShouldBe("Bearer");
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldBeNull();

            var payload = GetPayload(response);

            payload.Count().ShouldBe(9);
            payload.ShouldContainKeyAndValue("iss", "https://idsvr4");
            payload.ShouldContainKeyAndValue("client_id", "client.cnf");
            payload.Keys.ShouldContain("jti");
            payload.Keys.ShouldContain("iat");

            payload["aud"].ShouldBe("api");

            var scopes = payload["scope"] as JArray;
            scopes.First().ToString().ShouldBe("api1");

            var cnf = payload["cnf"] as JObject;
            cnf["x5t#S256"].ToString().ShouldBe("foo");
        }

        [Fact]
        public async Task Requesting_multiple_scopes_should_return_expected_payload()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "client",
                ClientSecret = "secret",
                Scope = "api1 api2"
            });

            response.IsError.ShouldBe(false);
            response.ExpiresIn.ShouldBe(3600);
            response.TokenType.ShouldBe("Bearer");
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldBeNull();

            var payload = GetPayload(response);

            payload.Count().ShouldBe(8);
            payload.ShouldContainKeyAndValue("iss", "https://idsvr4");
            payload.ShouldContainKeyAndValue("client_id", "client");
            payload.Keys.ShouldContain("jti");
            payload.Keys.ShouldContain("iat");
            
            payload["aud"].ShouldBe("api");

            var scopes = payload["scope"] as JArray;
            scopes.Count().ShouldBe(2);
            scopes.First().ToString().ShouldBe("api1");
            scopes.Skip(1).First().ToString().ShouldBe("api2");
        }

        [Fact]
        public async Task Request_with_no_explicit_scopes_should_return_expected_payload()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "client",
                ClientSecret = "secret"
            });

            response.IsError.ShouldBe(false);
            response.ExpiresIn.ShouldBe(3600);
            response.TokenType.ShouldBe("Bearer");
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldBeNull();

            var payload = GetPayload(response);

            payload.Count().ShouldBe(8);
            payload.ShouldContainKeyAndValue("iss", "https://idsvr4");
            payload.ShouldContainKeyAndValue("client_id", "client");
            payload.Keys.ShouldContain("jti");
            payload.Keys.ShouldContain("iat");

            var audiences = ((JArray)payload["aud"]).Select(x => x.ToString());
            audiences.Count().ShouldBe(2);
            audiences.ShouldContain("api");
            audiences.ShouldContain("other_api");

            var scopes = ((JArray)payload["scope"]).Select(x => x.ToString());
            scopes.Count().ShouldBe(3);
            scopes.ShouldContain("api1");
            scopes.ShouldContain("api2");
            scopes.ShouldContain("other_api");
        }

        [Fact]
        public async Task Client_without_default_scopes_skipping_scope_parameter_should_return_error()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "client.no_default_scopes",
                ClientSecret = "secret"
            });

            response.IsError.ShouldBe(true);
            response.ExpiresIn.ShouldBe(0);
            response.TokenType.ShouldBeNull();
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldBeNull();
            response.Error.ShouldBe(OidcConstants.TokenErrors.InvalidScope);
        }

        [Fact]
        public async Task Request_posting_client_secret_in_body_should_succeed()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "client",
                ClientSecret = "secret",
                Scope = "api1",

                ClientCredentialStyle = ClientCredentialStyle.PostBody
            });

            response.IsError.ShouldBe(false);
            response.ExpiresIn.ShouldBe(3600);
            response.TokenType.ShouldBe("Bearer");
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldBeNull();

            var payload = GetPayload(response);

            payload.ShouldContainKeyAndValue("iss", "https://idsvr4");
            payload.ShouldContainKeyAndValue("client_id", "client");

            payload["aud"].ShouldBe("api");

            var scopes = payload["scope"] as JArray;
            scopes.First().ToString().ShouldBe("api1");
        }


        [Fact]
        public async Task Request_For_client_with_no_secret_and_basic_authentication_should_succeed()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "client.no_secret",
                Scope = "api1"
            });

            response.IsError.ShouldBe(false);
            response.ExpiresIn.ShouldBe(3600);
            response.TokenType.ShouldBe("Bearer");
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldBeNull();

            var payload = GetPayload(response);
            
            payload.ShouldContainKeyAndValue("iss", "https://idsvr4");
            payload.ShouldContainKeyAndValue("client_id", "client.no_secret");

            payload["aud"].ShouldBe("api");

            var scopes = payload["scope"] as JArray;
            scopes.First().ToString().ShouldBe("api1");
        }

        [Fact]
        public async Task Request_with_invalid_client_secret_should_fail()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "client",
                ClientSecret = "invalid",
                Scope = "api1"
            });

            response.IsError.ShouldBe(true);
            response.Error.ShouldBe("invalid_client");
        }

        [Fact]
        public async Task Unknown_client_should_fail()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "invalid",
                ClientSecret = "secret",
                Scope = "api1"
            });

            response.IsError.ShouldBe(true);
            response.ErrorType.ShouldBe(ResponseErrorType.Protocol);
            response.HttpStatusCode.ShouldBe(HttpStatusCode.BadRequest);
            response.Error.ShouldBe("invalid_client");
        }

        [Fact]
        public async Task Implicit_client_should_not_use_client_credential_grant()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "implicit",
                Scope = "api1"
            });

            response.IsError.ShouldBe(true);
            response.ErrorType.ShouldBe(ResponseErrorType.Protocol);
            response.HttpStatusCode.ShouldBe(HttpStatusCode.BadRequest);
            response.Error.ShouldBe("unauthorized_client");
        }

        [Fact]
        public async Task Implicit_and_client_creds_client_should_not_use_client_credential_grant_without_secret()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "implicit_and_client_creds",
                ClientSecret = "invalid",
                Scope = "api1"
            });

            response.IsError.ShouldBe(true);
            response.ErrorType.ShouldBe(ResponseErrorType.Protocol);
            response.HttpStatusCode.ShouldBe(HttpStatusCode.BadRequest);
            response.Error.ShouldBe("invalid_client");
        }


        [Fact]
        public async Task Requesting_unknown_scope_should_fail()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "client",
                ClientSecret = "secret",
                Scope = "unknown"
            });

            response.IsError.ShouldBe(true);
            response.ErrorType.ShouldBe(ResponseErrorType.Protocol);
            response.HttpStatusCode.ShouldBe(HttpStatusCode.BadRequest);
            response.Error.ShouldBe("invalid_scope");
        }

        [Fact]
        public async Task Client_explicitly_requesting_identity_scope_should_fail()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "client.identityscopes",
                ClientSecret = "secret",
                Scope = "openid api1"
            });

            response.IsError.ShouldBe(true);
            response.ErrorType.ShouldBe(ResponseErrorType.Protocol);
            response.HttpStatusCode.ShouldBe(HttpStatusCode.BadRequest);
            response.Error.ShouldBe("invalid_scope");
        }

        [Fact]
        public async Task Client_explicitly_requesting_offline_access_should_fail()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "client",
                ClientSecret = "secret",
                Scope = "api1 offline_access"
            });

            response.IsError.ShouldBe(true);
            response.ErrorType.ShouldBe(ResponseErrorType.Protocol);
            response.HttpStatusCode.ShouldBe(HttpStatusCode.BadRequest);
            response.Error.ShouldBe("invalid_scope");
        }

        [Fact]
        public async Task Requesting_unauthorized_scope_should_fail()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "client",
                ClientSecret = "secret",
                Scope = "api3"
            });

            response.IsError.ShouldBe(true);
            response.ErrorType.ShouldBe(ResponseErrorType.Protocol);
            response.HttpStatusCode.ShouldBe(HttpStatusCode.BadRequest);
            response.Error.ShouldBe("invalid_scope");
        }

        [Fact]
        public async Task Requesting_authorized_and_unauthorized_scopes_should_fail()
        {
            var response = await _client.RequestClientCredentialsTokenAsync(new ClientCredentialsTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "client",
                ClientSecret = "secret",
                Scope = "api1 api3"
            });

            response.IsError.ShouldBe(true);
            response.ErrorType.ShouldBe(ResponseErrorType.Protocol);
            response.HttpStatusCode.ShouldBe(HttpStatusCode.BadRequest);
            response.Error.ShouldBe("invalid_scope");
        }

        private Dictionary<string, object> GetPayload(TokenResponse response)
        {
            var token = response.AccessToken.Split('.').Skip(1).Take(1).First();
            var dictionary = JsonConvert.DeserializeObject<Dictionary<string, object>>(
                Encoding.UTF8.GetString(Base64Url.DecodeFromChars(token)));

            return dictionary;
        }
    }
}