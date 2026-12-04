<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Unit\FreeDSx\Ldap\Protocol\ServerProtocolHandler;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\GeneratedEntryResponder;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerRootDseHandler;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\NamingContext\NamingContextResolver;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class ServerRootDseHandlerTest extends TestCase
{
    use ServerContainerTrait;

    private ServerRootDseHandler $subject;

    private TokenInterface&MockObject $mockToken;

    private ServerOptions $options;

    private ReadEntryInterface&MockObject $mockStorage;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::defaults();
        $this->mockToken = $this->createMock(TokenInterface::class);
        $this->withStorageNamingContexts([]);
    }

    public function test_it_should_send_back_a_RootDSE(): void
    {
        $this->options->setDseVendorName('Foo');
        $this->withStorageNamingContexts(['dc=Foo,dc=Bar']);

        $search = $this->rootDseSearch('*', '+');

        $stream = $this->subject->handleRequest(
            $search,
            $this->mockToken,
        );

        $this->assertEquals(
            [
                new LdapMessageResponse(1, new SearchResultEntry(Entry::create('', [
                    'objectClass' => ['top'],
                    'namingContexts' => 'dc=Foo,dc=Bar',
                    'subschemaSubentry' => ['cn=Subschema'],
                    'supportedControl' => [
                        Control::OID_PAGING,
                        Control::OID_SORTING,
                        Control::OID_VLV,
                        Control::OID_RELAX_RULES,
                        Control::OID_PROXY_AUTHORIZATION,
                        Control::OID_MANAGE_DSA_IT,
                        Control::OID_ASSERTION,
                        Control::OID_PRE_READ,
                        Control::OID_POST_READ,
                        Control::OID_SUBTREE_DELETE,
                        Control::OID_SUBENTRIES,
                        Control::OID_PWD_POLICY,
                    ],
                    'supportedExtension' => [
                        ExtendedRequest::OID_WHOAMI,
                        ExtendedRequest::OID_PWD_MODIFY,
                        ExtendedRequest::OID_CANCEL,
                    ],
                    'supportedFeatures' => [
                        '1.3.6.1.4.1.4203.1.5.1',
                        '1.3.6.1.4.1.4203.1.5.3',
                    ],
                    'supportedLDAPVersion' => ['3'],
                    'vendorName' => 'Foo',
                ]))),
                new LdapMessageResponse(1, new SearchResultDone(0)),
            ],
            [...$stream->messages],
        );
    }

    public function test_it_hides_a_server_internal_naming_context_from_clients(): void
    {
        $this->withStorageNamingContexts([
            'dc=Foo,dc=Bar',
            NamingContextRegistry::CONFIG_SUFFIX,
        ]);

        $stream = $this->subject->handleRequest(
            $this->rootDseSearch('*', '+'),
            $this->mockToken,
        );
        $messages = [...$stream->messages];

        /** @var SearchResultEntry $result */
        $result = $messages[0]->getResponse();

        self::assertSame(
            ['dc=Foo,dc=Bar'],
            $result->getEntry()
                ->get('namingContexts')
                ?->getValues(),
        );
    }

    public function test_it_always_advertises_paging_and_password_modify(): void
    {
        $search = $this->rootDseSearch('*', '+');

        $stream = $this->subject->handleRequest(
            $search,
            $this->mockToken,
        );
        $messages = [...$stream->messages];

        /** @var SearchResultEntry $result */
        $result = $messages[0]->getResponse();
        $entry = $result->getEntry();

        self::assertTrue($entry->get('supportedControl')?->has(Control::OID_PAGING) === true);
        self::assertTrue($entry->get('supportedExtension')?->has(ExtendedRequest::OID_PWD_MODIFY) === true);
    }

    public function test_it_always_advertises_the_password_policy_control(): void
    {
        $search = $this->rootDseSearch('*', '+');

        $stream = $this->subject->handleRequest(
            $search,
            $this->mockToken,
        );
        $messages = [...$stream->messages];

        /** @var SearchResultEntry $result */
        $result = $messages[0]->getResponse();
        $entry = $result->getEntry();

        self::assertTrue($entry->get('supportedControl')?->has(Control::OID_PWD_POLICY) === true);
    }

    public function test_it_advertises_the_sync_control_when_sync_is_enabled(): void
    {
        $this->subject = new ServerRootDseHandler(
            $this->options,
            $this->responder(),
            new NamingContextResolver(
                $this->mockStorage,
                NamingContextRegistry::forServerDefaults(),
            ),
            true,
        );

        $search = $this->rootDseSearch('*', '+');

        $stream = $this->subject->handleRequest(
            $search,
            $this->mockToken,
        );
        $messages = [...$stream->messages];

        /** @var SearchResultEntry $result */
        $result = $messages[0]->getResponse();

        self::assertTrue($result->getEntry()->get('supportedControl')?->has(Control::OID_SYNC_REQUEST) === true);
    }

    public function test_it_should_include_supported_sasl_mechanisms_when_configured(): void
    {
        $this->options
            ->setSaslMechanisms(ServerOptions::SASL_PLAIN, ServerOptions::SASL_CRAM_MD5);

        $search = $this->rootDseSearch('*', '+');

        $stream = $this->subject->handleRequest(
            $search,
            $this->mockToken,
        );
        $messages = [...$stream->messages];

        /** @var SearchResultEntry $result */
        $result = $messages[0]->getResponse();
        $attribute = $result->getEntry()->get('supportedSaslMechanisms');

        self::assertNotNull($attribute);
        self::assertTrue($attribute->has(ServerOptions::SASL_PLAIN));
        self::assertTrue($attribute->has(ServerOptions::SASL_CRAM_MD5));
        self::assertEquals(
            new LdapMessageResponse(
                1,
                new SearchResultDone(0),
            ),
            $messages[1],
        );
    }

    public function test_it_should_only_return_attribute_names_from_the_RootDSE_if_requested(): void
    {
        $this->options->setDseVendorName('Foo');
        $this->withStorageNamingContexts(['dc=Foo,dc=Bar']);

        $search = new LdapMessageRequest(
            1,
            $this->rootDseRequest('*', '+')->setAttributesOnly(true),
        );

        $stream = $this->subject->handleRequest(
            $search,
            $this->mockToken,
        );

        $this->assertEquals(
            [
                new LdapMessageResponse(1, new SearchResultEntry(Entry::create('', [
                    'objectClass' => [],
                    'namingContexts' => [],
                    'subschemaSubentry' => [],
                    'supportedControl' => [],
                    'supportedExtension' => [],
                    'supportedFeatures' => [],
                    'supportedLDAPVersion' => [],
                    'vendorName' => [],
                ]))),
                new LdapMessageResponse(1, new SearchResultDone(0)),
            ],
            [...$stream->messages],
        );
    }

    public function test_it_advertises_subschema_subentry_in_rootdse(): void
    {
        $search = $this->rootDseSearch('*', '+');

        $stream = $this->subject->handleRequest($search, $this->mockToken);
        $messages = [...$stream->messages];

        /** @var SearchResultEntry $result */
        $result = $messages[0]->getResponse();
        $attr = $result->getEntry()->get('subschemaSubentry');

        self::assertNotNull($attr);
        self::assertTrue($attr->has('cn=Subschema'));
    }

    public function test_the_all_operational_selector_returns_every_root_dse_attribute_but_objectClass(): void
    {
        $this->options->setDseVendorName('Foo');
        $this->withStorageNamingContexts(['dc=Foo,dc=Bar']);

        self::assertSame(
            [
                'namingContexts',
                'subschemaSubentry',
                'supportedControl',
                'supportedExtension',
                'supportedFeatures',
                'supportedLDAPVersion',
                'vendorName',
            ],
            $this->attributeNamesFor('+'),
        );
    }

    /**
     * Every RootDSE attribute but objectClass is operational, so neither selector reaches them.
     */
    public function test_a_bare_read_returns_only_objectClass(): void
    {
        self::assertSame(
            ['objectClass'],
            $this->attributeNamesFor(),
        );
        self::assertSame(
            ['objectClass'],
            $this->attributeNamesFor('*'),
        );
    }

    public function test_the_no_attributes_selector_returns_an_empty_root_dse(): void
    {
        self::assertSame(
            [],
            $this->attributeNamesFor('1.1'),
        );
    }

    public function test_an_explicitly_named_root_dse_attribute_matches_regardless_of_case(): void
    {
        self::assertSame(
            ['supportedControl'],
            $this->attributeNamesFor('SUPPORTEDCONTROL'),
        );
    }

    public function test_it_should_only_return_specific_attributes_from_the_RootDSE_if_requested(): void
    {
        $this->options->setDseVendorName('Foo');
        $this->withStorageNamingContexts(['dc=Foo,dc=Bar']);

        $search = $this->rootDseSearch('namingcontexts');

        $entry = Entry::create('', ['namingContexts' => 'dc=Foo,dc=Bar']);

        $stream = $this->subject->handleRequest(
            $search,
            $this->mockToken,
        );

        $this->assertEquals(
            [
                new LdapMessageResponse(
                    1,
                    new SearchResultEntry($entry),
                ),
                new LdapMessageResponse(1, new SearchResultDone(0)),
            ],
            [...$stream->messages],
        );
    }

    /**
     * A base-scoped search of the RootDSE, selecting the given attributes.
     */
    private function rootDseRequest(string ...$selectors): SearchRequest
    {
        return (new SearchRequest(Filters::present('objectClass')))
            ->base('')
            ->useBaseScope()
            ->setAttributes(...$selectors);
    }

    private function rootDseSearch(string ...$selectors): LdapMessageRequest
    {
        return new LdapMessageRequest(
            1,
            $this->rootDseRequest(...$selectors),
        );
    }

    /**
     * @return list<string>
     */
    private function attributeNamesFor(string ...$selectors): array
    {
        $stream = $this->subject->handleRequest(
            $this->rootDseSearch(...$selectors),
            $this->mockToken,
        );
        $messages = [...$stream->messages];

        /** @var SearchResultEntry $result */
        $result = $messages[0]->getResponse();

        return array_values(array_map(
            static fn(Attribute $attribute): string => $attribute->getName(),
            $result->getEntry()->getAttributes(),
        ));
    }

    /**
     * @param list<string> $dns
     */
    private function withStorageNamingContexts(array $dns): void
    {
        $this->mockStorage = $this->createMock(ReadEntryInterface::class);
        $this->mockStorage
            ->method('rootDnList')
            ->willReturn(array_map(
                fn(string $dn): Dn => new Dn($dn),
                $dns,
            ));

        $this->subject = new ServerRootDseHandler(
            $this->options,
            $this->responder(),
            new NamingContextResolver(
                $this->mockStorage,
                NamingContextRegistry::forServerDefaults(),
            ),
        );
    }

    private function responder(): GeneratedEntryResponder
    {
        return new GeneratedEntryResponder(
            new RuleBasedAccessControl(),
            $this->fromContainer(
                FilterEvaluatorInterface::class,
                options: $this->options,
            ),
            $this->options->getSchema(),
        );
    }
}
