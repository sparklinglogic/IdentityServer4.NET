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
    public class UserInfoEndpointClient: IAsyncLifetime
    {
        private const string TokenEndpoint = "https://server/connect/token";
        private const string UserInfoEndpoint = "https://server/connect/userinfo";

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
        public async Task Valid_client_with_GET_should_succeed()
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

            response.IsError.ShouldBeFalse();

            var userInfo = await _client.GetUserInfoAsync(new UserInfoRequest
            {
                Address = UserInfoEndpoint,
                Token = response.AccessToken
            });

            userInfo.IsError.ShouldBeFalse();
            userInfo.Claims.Count().ShouldBe(3);

            userInfo.Claims.ShouldContain(c => c.Type == "sub" && c.Value == "88421113");
            userInfo.Claims.ShouldContain(c => c.Type == "email" && c.Value == "BobSmith@email.com");
            userInfo.Claims.ShouldContain(c => c.Type == "email_verified" && c.Value == "true");
        }

        [Fact]
        public async Task Request_address_scope_should_return_expected_response()
        {
            var response = await _client.RequestPasswordTokenAsync(new PasswordTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "roclient",
                ClientSecret = "secret",

                Scope = "openid address",
                UserName = "bob",
                Password = "bob"
            });

            response.IsError.ShouldBeFalse();

            var userInfo = await _client.GetUserInfoAsync(new UserInfoRequest
            {
                Address = UserInfoEndpoint,
                Token = response.AccessToken
            });

            userInfo.IsError.ShouldBeFalse();
            userInfo.Claims.First().Value.ShouldBe("{ 'street_address': 'One Hacker Way', 'locality': 'Heidelberg', 'postal_code': 69118, 'country': 'Germany' }");
        }

        [Fact]
        public async Task Using_a_token_with_no_identity_scope_should_fail()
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

            response.IsError.ShouldBeFalse();

            var userInfo = await _client.GetUserInfoAsync(new UserInfoRequest
            {
                Address = UserInfoEndpoint,
                Token = response.AccessToken
            });

            userInfo.IsError.ShouldBeTrue();
            userInfo.HttpStatusCode.ShouldBe(HttpStatusCode.Forbidden);
        }

        [Fact]
        public async Task Using_a_token_with_an_identity_scope_but_no_openid_should_fail()
        {
            var response = await _client.RequestPasswordTokenAsync(new PasswordTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "roclient",
                ClientSecret = "secret",

                Scope = "email api1",
                UserName = "bob",
                Password = "bob"
            });

            response.IsError.ShouldBeFalse();

            var userInfo = await _client.GetUserInfoAsync(new UserInfoRequest
            {
                Address = UserInfoEndpoint,
                Token = response.AccessToken
            });

            userInfo.IsError.ShouldBeTrue();
            userInfo.HttpStatusCode.ShouldBe(HttpStatusCode.Forbidden);
        }

        [Fact]
        public async Task Invalid_token_should_fail()
        {
            var userInfo = await _client.GetUserInfoAsync(new UserInfoRequest
            {
                Address = UserInfoEndpoint,
                Token = "invalid"
            });

            userInfo.IsError.ShouldBeTrue();
            userInfo.HttpStatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }

        [Fact]
        public async Task Complex_json_should_be_correct()
        {
            var response = await _client.RequestPasswordTokenAsync(new PasswordTokenRequest
            {
                Address = TokenEndpoint,
                ClientId = "roclient",
                ClientSecret = "secret",

                Scope = "openid email api1 api4.with.roles roles",
                UserName = "bob",
                Password = "bob"
            });

            response.IsError.ShouldBeFalse();
            
            var payload = GetPayload(response);

            var scopes = ((JArray)payload["scope"]).Select(x => x.ToString()).ToArray();
            scopes.Length.ShouldBe(5);
            scopes.ShouldContain("openid");
            scopes.ShouldContain("email");
            scopes.ShouldContain("api1");
            scopes.ShouldContain("api4.with.roles");
            scopes.ShouldContain("roles");

            var roles = ((JArray)payload["role"]).Select(x => x.ToString()).ToArray();
            roles.Length.ShouldBe(2);
            roles.ShouldContain("Geek");
            roles.ShouldContain("Developer");

            var userInfo = await _client.GetUserInfoAsync(new UserInfoRequest
            {
                Address = UserInfoEndpoint,
                Token = response.AccessToken
            });

            roles = userInfo.Json?.GetProperty("role").EnumerateArray().Select(x => x.ToString()).ToArray();
            roles.Length.ShouldBe(2);
            roles.ShouldContain("Geek");
            roles.ShouldContain("Developer");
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