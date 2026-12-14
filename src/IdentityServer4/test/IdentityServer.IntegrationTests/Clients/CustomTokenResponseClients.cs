// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.


using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Linq;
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
    public class CustomTokenResponseClients: IAsyncLifetime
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
                        .UseStartup<StartupWithCustomTokenResponses>();
                    //.UseKestrel();
                })
                .Build();
            await _host.StartAsync();

            var server = _host.GetTestServer();

            _client = server.CreateClient();
        }

        [Fact]
        public async Task Resource_owner_success_should_return_custom_response()
        {
            var response = await _client.RequestPasswordTokenAsync(new PasswordTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "roclient",
                ClientSecret = "secret",

                UserName = "bob",
                Password = "bob",
                Scope = "api1"
            });

            // raw fields
            var fields = GetFields(response);
            fields.ShouldContainKeyAndValue("string_value", "some_string");
            ((Int64)fields["int_value"]).ShouldBe(42);

            object temp;
            fields.TryGetValue("identity_token", out temp).ShouldBeFalse();
            fields.TryGetValue("refresh_token", out temp).ShouldBeFalse();
            fields.TryGetValue("error", out temp).ShouldBeFalse();
            fields.TryGetValue("error_description", out temp).ShouldBeFalse();
            fields.TryGetValue("token_type", out temp).ShouldBeTrue();
            fields.TryGetValue("expires_in", out temp).ShouldBeTrue();

            var responseObject = fields["dto"] as JObject;
            responseObject.ShouldNotBeNull();

            var responseDto = GetDto(responseObject);
            var dto = CustomResponseDto.Create;

            responseDto.string_value.ShouldBe(dto.string_value);
            responseDto.int_value.ShouldBe(dto.int_value);
            responseDto.nested.string_value.ShouldBe(dto.nested.string_value);
            responseDto.nested.int_value.ShouldBe(dto.nested.int_value);


            // token client response
            response.IsError.ShouldBe(false);
            response.ExpiresIn.ShouldBe(3600);
            response.TokenType.ShouldBe("Bearer");
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldBeNull();
            

            // token content
            var payload = GetPayload(response);
            payload.Count().ShouldBe(12);
            payload.ShouldContainKeyAndValue("iss", "https://idsvr4");
            payload.ShouldContainKeyAndValue("client_id", "roclient");
            payload.ShouldContainKeyAndValue("sub", "bob");
            payload.ShouldContainKeyAndValue("idp", "local");

            payload["aud"].ShouldBe("api");

            var scopes = payload["scope"] as JArray;
            scopes.First().ToString().ShouldBe("api1");

            var amr = payload["amr"] as JArray;
            amr.Count().ShouldBe(1);
            amr.First().ToString().ShouldBe("password");
        }

        [Fact]
        public async Task Resource_owner_failure_should_return_custom_error_response()
        {
            var response = await _client.RequestPasswordTokenAsync(new PasswordTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "roclient",
                ClientSecret = "secret",

                UserName = "bob",
                Password = "invalid",
                Scope = "api1"
            });

            // raw fields
            var fields = GetFields(response);
            fields.ShouldContainKeyAndValue("string_value", "some_string");
            ((Int64)fields["int_value"]).ShouldBe(42);

            object temp;
            fields.TryGetValue("identity_token", out temp).ShouldBeFalse();
            fields.TryGetValue("refresh_token", out temp).ShouldBeFalse();
            fields.TryGetValue("error", out temp).ShouldBeTrue();
            fields.TryGetValue("error_description", out temp).ShouldBeTrue();
            fields.TryGetValue("token_type", out temp).ShouldBeFalse();
            fields.TryGetValue("expires_in", out temp).ShouldBeFalse();

            var responseObject = fields["dto"] as JObject;
            responseObject.ShouldNotBeNull();

            var responseDto = GetDto(responseObject);
            var dto = CustomResponseDto.Create;

            responseDto.string_value.ShouldBe(dto.string_value);
            responseDto.int_value.ShouldBe(dto.int_value);
            responseDto.nested.string_value.ShouldBe(dto.nested.string_value);
            responseDto.nested.int_value.ShouldBe(dto.nested.int_value);


            // token client response
            response.IsError.ShouldBe(true);
            response.Error.ShouldBe("invalid_grant");
            response.ErrorDescription.ShouldBe("invalid_credential");
            response.ExpiresIn.ShouldBe(0);
            response.TokenType.ShouldBeNull();
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldBeNull();
        }

        [Fact]
        public async Task Extension_grant_success_should_return_custom_response()
        {
            var response = await _client.RequestTokenAsync(new TokenRequest
            {
                Address = TokenEndpoint,
                GrantType = "custom",

                ClientId = "client.custom",
                ClientSecret = "secret",

                Parameters =
                {
                    { "scope", "api1" },
                    { "outcome", "succeed"}
                }
            });


            // raw fields
            var fields = GetFields(response);
            fields.ShouldContainKeyAndValue("string_value", "some_string");
            ((Int64)fields["int_value"]).ShouldBe(42);

            object temp;
            fields.TryGetValue("identity_token", out temp).ShouldBeFalse();
            fields.TryGetValue("refresh_token", out temp).ShouldBeFalse();
            fields.TryGetValue("error", out temp).ShouldBeFalse();
            fields.TryGetValue("error_description", out temp).ShouldBeFalse();
            fields.TryGetValue("token_type", out temp).ShouldBeTrue();
            fields.TryGetValue("expires_in", out temp).ShouldBeTrue();

            var responseObject = fields["dto"] as JObject;
            responseObject.ShouldNotBeNull();

            var responseDto = GetDto(responseObject);
            var dto = CustomResponseDto.Create;

            responseDto.string_value.ShouldBe(dto.string_value);
            responseDto.int_value.ShouldBe(dto.int_value);
            responseDto.nested.string_value.ShouldBe(dto.nested.string_value);
            responseDto.nested.int_value.ShouldBe(dto.nested.int_value);


            // token client response
            response.IsError.ShouldBe(false);
            response.ExpiresIn.ShouldBe(3600);
            response.TokenType.ShouldBe("Bearer");
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldBeNull();


            // token content
            var payload = GetPayload(response);
            payload.Count().ShouldBe(12);
            payload.ShouldContainKeyAndValue("iss", "https://idsvr4");
            payload.ShouldContainKeyAndValue("client_id", "client.custom");
            payload.ShouldContainKeyAndValue("sub", "bob");
            payload.ShouldContainKeyAndValue("idp", "local");

            payload["aud"].ShouldBe("api");

            var scopes = payload["scope"] as JArray;
            scopes.First().ToString().ShouldBe("api1");

            var amr = payload["amr"] as JArray;
            amr.Count().ShouldBe(1);
            amr.First().ToString().ShouldBe("custom");

        }

        [Fact]
        public async Task Extension_grant_failure_should_return_custom_error_response()
        {
            var response = await _client.RequestTokenAsync(new TokenRequest
            {
                Address = TokenEndpoint,
                GrantType = "custom",

                ClientId = "client.custom",
                ClientSecret = "secret",

                Parameters =
                {
                    { "scope", "api1" },
                    { "outcome", "fail"}
                }
            });


            // raw fields
            var fields = GetFields(response);
            fields.ShouldContainKeyAndValue("string_value", "some_string");
            ((Int64)fields["int_value"]).ShouldBe(42);

            object temp;
            fields.TryGetValue("identity_token", out temp).ShouldBeFalse();
            fields.TryGetValue("refresh_token", out temp).ShouldBeFalse();
            fields.TryGetValue("error", out temp).ShouldBeTrue();
            fields.TryGetValue("error_description", out temp).ShouldBeTrue();
            fields.TryGetValue("token_type", out temp).ShouldBeFalse();
            fields.TryGetValue("expires_in", out temp).ShouldBeFalse();

            var responseObject = fields["dto"] as JObject;
            responseObject.ShouldNotBeNull();

            var responseDto = GetDto(responseObject);
            var dto = CustomResponseDto.Create;

            responseDto.string_value.ShouldBe(dto.string_value);
            responseDto.int_value.ShouldBe(dto.int_value);
            responseDto.nested.string_value.ShouldBe(dto.nested.string_value);
            responseDto.nested.int_value.ShouldBe(dto.nested.int_value);


            // token client response
            response.IsError.ShouldBe(true);
            response.Error.ShouldBe("invalid_grant");
            response.ErrorDescription.ShouldBe("invalid_credential");
            response.ExpiresIn.ShouldBe(0);
            response.TokenType.ShouldBeNull();
            response.IdentityToken.ShouldBeNull();
            response.RefreshToken.ShouldBeNull();
        }

        private CustomResponseDto GetDto(JObject responseObject)
        {
            return responseObject.ToObject<CustomResponseDto>();
        }

        private Dictionary<string, object> GetFields(TokenResponse response)
        {
            return JsonConvert.DeserializeObject<Dictionary<string, object>>(response.Json.ToString());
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