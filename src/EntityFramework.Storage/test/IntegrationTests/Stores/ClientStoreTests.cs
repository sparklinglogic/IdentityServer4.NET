// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.


using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Shouldly;
using IdentityServer4.EntityFramework.DbContexts;
using IdentityServer4.EntityFramework.Mappers;
using IdentityServer4.EntityFramework.Options;
using IdentityServer4.EntityFramework.Stores;
using IdentityServer4.Models;
using Microsoft.EntityFrameworkCore;
using Xunit;
using Xunit.Sdk;

namespace IdentityServer4.EntityFramework.IntegrationTests.Stores
{
    public class ClientStoreTests : IntegrationTest<ClientStoreTests, ConfigurationDbContext, ConfigurationStoreOptions>
    {
        public ClientStoreTests(DatabaseProviderFixture<ConfigurationDbContext> fixture) : base(fixture)
        {
            foreach (var options in TestDatabaseProviders.Select(x => x.Data).ToList())
            {
                using (var context = new ConfigurationDbContext(options, StoreOptions))
                {
                    context.Database.EnsureCreated();
                }
            }
        }

        [Theory, MemberData(nameof(TestDatabaseProviders))]
        public async Task FindClientByIdAsync_WhenClientDoesNotExist_ExpectNull(DbContextOptions<ConfigurationDbContext> options)
        {
            using (var context = new ConfigurationDbContext(options, StoreOptions))
            {
                var store = new ClientStore(context, FakeLogger<ClientStore>.Create());
                var client = await store.FindClientByIdAsync(Guid.NewGuid().ToString());
                client.ShouldBeNull();
            }
        }

        [Theory, MemberData(nameof(TestDatabaseProviders))]
        public async Task FindClientByIdAsync_WhenClientExists_ExpectClientRetured(DbContextOptions<ConfigurationDbContext> options)
        {
            var testClient = new Client
            {
                ClientId = "test_client",
                ClientName = "Test Client"
            };

            using (var context = new ConfigurationDbContext(options, StoreOptions))
            {
                context.Clients.Add(testClient.ToEntity());
                context.SaveChanges();
            }

            Client client;
            using (var context = new ConfigurationDbContext(options, StoreOptions))
            {
                var store = new ClientStore(context, FakeLogger<ClientStore>.Create());
                client = await store.FindClientByIdAsync(testClient.ClientId);
            }

            client.ShouldNotBeNull();
        }

        [Theory, MemberData(nameof(TestDatabaseProviders))]
        public async Task FindClientByIdAsync_WhenClientExistsWithCollections_ExpectClientReturnedCollections(DbContextOptions<ConfigurationDbContext> options)
        {
            var testClient = new Client
            {
                ClientId = "properties_test_client",
                ClientName = "Properties Test Client",
                AllowedCorsOrigins = new List<string> {"https://localhost"},
                AllowedGrantTypes = GrantTypes.HybridAndClientCredentials,
                AllowedScopes = new List<string> {"openid", "profile", "api1"},
                Claims = new List<ClientClaim> {new ClientClaim("test", "value")},
                ClientSecrets = new List<Secret> {new Secret("secret".Sha256())},
                IdentityProviderRestrictions = new List<string> {"AD"},
                PostLogoutRedirectUris = new List<string> {"https://locahost/signout-callback"},
                Properties = {{"foo1", "bar1"}, {"foo2", "bar2"},},
                RedirectUris = new List<string>{"https://locahost/signin"}
            };

            testClient.AllowedIdentityTokenSigningAlgorithms = new List<string>();

            using (var context = new ConfigurationDbContext(options, StoreOptions))
            {
                context.Clients.Add(testClient.ToEntity());
                context.SaveChanges();
            }

            Client client;
            using (var context = new ConfigurationDbContext(options, StoreOptions))
            {
                var store = new ClientStore(context, FakeLogger<ClientStore>.Create());
                client = await store.FindClientByIdAsync(testClient.ClientId);
            }

            client.ShouldBeEquivalentTo(testClient);
        }

        [Theory, MemberData(nameof(TestDatabaseProviders))]
        public async Task FindClientByIdAsync_WhenClientsExistWithManyCollections_ExpectClientReturnedInUnderFiveSeconds(DbContextOptions<ConfigurationDbContext> options)
        {
            var testClient = new Client
            {
                ClientId = "test_client_with_uris",
                ClientName = "Test client with URIs",
                AllowedScopes = new List<string> {"openid", "profile", "api1"},
                AllowedGrantTypes = GrantTypes.CodeAndClientCredentials
            };
            testClient.ClientSecrets = new List<Secret>();
            testClient.Claims = new List<ClientClaim>();
            testClient.AllowedIdentityTokenSigningAlgorithms = new List<string>();
            testClient.IdentityProviderRestrictions = new List<string>();
            testClient.RedirectUris = new List<string>();
            testClient.PostLogoutRedirectUris = new List<string>();
            testClient.AllowedCorsOrigins = new List<string>();
            for (int i = 0; i < 50; i++)
            {
                testClient.RedirectUris.Add($"https://localhost/{i}");
                testClient.PostLogoutRedirectUris.Add($"https://localhost/{i}");
                testClient.AllowedCorsOrigins.Add($"https://localhost:{i}");
            }

            using (var context = new ConfigurationDbContext(options, StoreOptions))
            {
                context.Clients.Add(testClient.ToEntity());

                for (int i = 0; i < 50; i++)
                {
                    context.Clients.Add(new Client
                    {
                        ClientId = testClient.ClientId + i,
                        ClientName = testClient.ClientName,
                        AllowedScopes = testClient.AllowedScopes,
                        AllowedGrantTypes = testClient.AllowedGrantTypes,
                        RedirectUris = testClient.RedirectUris,
                        PostLogoutRedirectUris = testClient.PostLogoutRedirectUris,
                        AllowedCorsOrigins = testClient.AllowedCorsOrigins,
                    }.ToEntity());
                }

                context.SaveChanges();
            }
            
            using (var context = new ConfigurationDbContext(options, StoreOptions))
            {
                var store = new ClientStore(context, FakeLogger<ClientStore>.Create());

                const int timeout = 5000;
                var task = Task.Run(() => store.FindClientByIdAsync(testClient.ClientId));

                var result = await Task.WhenAny(task, Task.Delay(timeout));

                if (result == task)
                {
                    var client = await task;
                    client.ShouldBeEquivalentTo(testClient);
                }
                else
                {
                    throw TestTimeoutException.ForTimedOutTest(timeout);
                }
            }
        }
    }
}