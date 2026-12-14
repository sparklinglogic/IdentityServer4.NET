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
    public class ResourceOwnerClient: IAsyncLifetime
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
        public async Task Valid_user_should_succeed_with_expected_response_payload()
        {
            var response = await _client.RequestPasswordTokenAsync(new PasswordTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "roclient",
                ClientSecret = "secret",

                Scope = "api1",
                UserName = "bob",
                Password = "bob"
            });

            response.IsError.ShouldBe(false);
            response.ExpiresIn.ShouldBe(3600);
            response.TokenType.ShouldBe("Bearer");
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldBeNull();

            var payload = GetPayload(response);

            payload.Count().ShouldBe(12);
            payload.ShouldContainKeyAndValue("iss", "https://idsvr4");
            payload.ShouldContainKeyAndValue("client_id", "roclient");
            payload.ShouldContainKeyAndValue("sub", "88421113");
            payload.ShouldContainKeyAndValue("idp", "local");
            payload.Keys.ShouldContain("jti");
            payload.Keys.ShouldContain("iat");
            
            payload["aud"].ShouldBe("api");

            var scopes = ((JArray)payload["scope"]).Select(x => x.ToString());
            scopes.Count().ShouldBe(1);
            scopes.ShouldContain("api1");

            var amr = payload["amr"] as JArray;
            amr.Count().ShouldBe(1);
            amr.First().ToString().ShouldBe("pwd");
        }

        [Fact]
        public async Task Request_with_no_explicit_scopes_should_return_allowed_scopes()
        {
            var response = await _client.RequestPasswordTokenAsync(new PasswordTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "roclient",
                ClientSecret = "secret",

                UserName = "bob",
                Password = "bob"
            });

            response.IsError.ShouldBe(false);
            response.ExpiresIn.ShouldBe(3600);
            response.TokenType.ShouldBe("Bearer");
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldNotBeNull();

            var payload = GetPayload(response);
            
            payload.ShouldContainKeyAndValue("iss", "https://idsvr4");
            payload.ShouldContainKeyAndValue("client_id", "roclient");
            payload.ShouldContainKeyAndValue("sub", "88421113");
            payload.ShouldContainKeyAndValue("idp", "local");

            payload["aud"].ShouldBe("api");

            var amr = payload["amr"] as JArray;
            amr.Count().ShouldBe(1);
            amr.First().ToString().ShouldBe("pwd");

            var scopes = ((JArray)payload["scope"]).Select(x => x.ToString());
            scopes.Count().ShouldBe(8);

            // {[  "address",  "api1",  "api2", "api4.with.roles", "email",  "offline_access",  "openid", "role"]}

            scopes.ShouldContain("address");
            scopes.ShouldContain("api1");
            scopes.ShouldContain("api2");
            scopes.ShouldContain("api4.with.roles");
            scopes.ShouldContain("email");
            scopes.ShouldContain("offline_access");
            scopes.ShouldContain("openid");
            scopes.ShouldContain("roles");
        }

        [Fact]
        public async Task Request_containing_identity_scopes_should_return_expected_payload()
        {
            var response = await _client.RequestPasswordTokenAsync(new PasswordTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "roclient",
                ClientSecret = "secret",

                Scope = "openid email api1",
                UserName = "bob",
                Password = "bob"
            });

            response.IsError.ShouldBe(false);
            response.ExpiresIn.ShouldBe(3600);
            response.TokenType.ShouldBe("Bearer");
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldBeNull();

            var payload = GetPayload(response);

            payload.Count().ShouldBe(12);
            payload.ShouldContainKeyAndValue("iss", "https://idsvr4");
            payload.ShouldContainKeyAndValue("client_id", "roclient");
            payload.ShouldContainKeyAndValue("sub", "88421113");
            payload.ShouldContainKeyAndValue("idp", "local");
            payload.Keys.ShouldContain("jti");
            payload.Keys.ShouldContain("iat");

            payload["aud"].ShouldBe("api");

            var amr = payload["amr"] as JArray;
            amr.Count().ShouldBe(1);
            amr.First().ToString().ShouldBe("pwd");

            var scopes = ((JArray)payload["scope"]).Select(x=>x.ToString());
            scopes.Count().ShouldBe(3);
            scopes.ShouldContain("api1");
            scopes.ShouldContain("email");
            scopes.ShouldContain("openid");
        }

        [Fact]
        public async Task Request_for_refresh_token_should_return_expected_payload()
        {
            var response = await _client.RequestPasswordTokenAsync(new PasswordTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "roclient",
                ClientSecret = "secret",

                Scope = "openid email api1 offline_access",
                UserName = "bob",
                Password = "bob"
            });

            response.IsError.ShouldBe(false);
            response.ExpiresIn.ShouldBe(3600);
            response.TokenType.ShouldBe("Bearer");
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldNotBeNullOrWhiteSpace();

            var payload = GetPayload(response);

            payload.Count().ShouldBe(12);
            payload.ShouldContainKeyAndValue("iss", "https://idsvr4");
            payload.ShouldContainKeyAndValue("client_id", "roclient");
            payload.ShouldContainKeyAndValue("sub", "88421113");
            payload.ShouldContainKeyAndValue("idp", "local");
            payload.Keys.ShouldContain("jti");
            payload.Keys.ShouldContain("iat");

            payload["aud"].ShouldBe("api");

            var amr = payload["amr"] as JArray;
            amr.Count().ShouldBe(1);
            amr.First().ToString().ShouldBe("pwd");

            var scopes = ((JArray)payload["scope"]).Select(x => x.ToString());
            scopes.Count().ShouldBe(4);
            scopes.ShouldContain("api1");
            scopes.ShouldContain("email");
            scopes.ShouldContain("offline_access");
            scopes.ShouldContain("openid");
        }

        [Fact]
        public async Task Unknown_user_should_fail()
        {
            var response = await _client.RequestPasswordTokenAsync(new PasswordTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "roclient",
                ClientSecret = "secret",

                Scope = "api1",
                UserName = "unknown",
                Password = "bob"
            });

            response.IsError.ShouldBe(true);
            response.ErrorType.ShouldBe(ResponseErrorType.Protocol);
            response.HttpStatusCode.ShouldBe(HttpStatusCode.BadRequest);
            response.Error.ShouldBe("invalid_grant");
        }
        
        [Fact]
        public async Task User_with_empty_password_should_succeed()
        {
            var response = await _client.RequestPasswordTokenAsync(new PasswordTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "roclient",
                ClientSecret = "secret",

                Scope = "api1",
                UserName = "bob_no_password"
            });

            response.IsError.ShouldBe(false);
        }

        [Theory]
        [InlineData("invalid")]
        [InlineData("")]
        public async Task User_with_invalid_password_should_fail(string password)
        {
            var response = await _client.RequestPasswordTokenAsync(new PasswordTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "roclient",
                ClientSecret = "secret",

                Scope = "api1",
                UserName = "bob",
                Password = password
            });

            response.IsError.ShouldBe(true);
            response.ErrorType.ShouldBe(ResponseErrorType.Protocol);
            response.HttpStatusCode.ShouldBe(HttpStatusCode.BadRequest);
            response.Error.ShouldBe("invalid_grant");
        }


        private static Dictionary<string, object> GetPayload(Duende.IdentityModel.Client.TokenResponse response)
        {
            var token = response.AccessToken.Split('.').Skip(1).Take(1).First();
            var dictionary = JsonConvert.DeserializeObject<Dictionary<string, object>>(
                Encoding.UTF8.GetString(Base64Url.DecodeFromChars(token)));

            return dictionary;
        }
    }
}