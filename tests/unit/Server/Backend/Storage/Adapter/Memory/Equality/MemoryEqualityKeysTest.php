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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality;

use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\AttributeSearchBindNameResolver;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityKeys;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class MemoryEqualityKeysTest extends TestCase
{
    use ServerContainerTrait;

    public function test_the_default_bind_name_attribute_is_indexed(): void
    {
        $keys = $this->fromContainer(MemoryEqualityKeys::class);

        self::assertSame(
            ['uid', null],
            [
                $keys->indexedName('userID'),
                $keys->indexedName('mail'),
            ],
        );
    }

    public function test_a_configured_attribute_search_indexes_its_attribute(): void
    {
        $keys = $this->keysSearching('mail');

        self::assertSame(
            ['mail', null],
            [
                $keys->indexedName('mail'),
                $keys->indexedName('uid'),
            ],
        );
    }

    public function test_a_custom_resolver_indexes_nothing(): void
    {
        $keys = $this->fromContainer(
            MemoryEqualityKeys::class,
            options: TestServerOptions::defaults()->setIdentityResolver(
                $this->createMock(BindNameResolverInterface::class),
            ),
        );

        self::assertNull($keys->indexedName('uid'));
    }

    public function test_a_derived_attribute_is_not_indexed(): void
    {
        self::assertNull($this->keysSearching('entryDN')->indexedName('entryDN'));
    }

    public function test_an_attribute_whose_rule_is_not_keyed_is_not_indexed(): void
    {
        self::assertNull($this->keysSearching('uidNumber')->indexedName('uidNumber'));
    }

    public function test_an_attribute_with_no_rule_is_recorded_by_how_its_values_are_keyed(): void
    {
        self::assertSame(
            [
                MatchingRuleOid::OID_OCTET_STRING_MATCH,
                '',
            ],
            [
                $this->keysSearching('jpegPhoto')->rules()['jpegphoto'] ?? null,
                $this->keysSearching('telexNumber')->rules()['telexnumber'] ?? null,
            ],
        );
    }

    private function keysSearching(string $attribute): MemoryEqualityKeys
    {
        return $this->fromContainer(
            MemoryEqualityKeys::class,
            options: TestServerOptions::defaults()->setIdentityResolver(new AttributeSearchBindNameResolver(
                'dc=foo,dc=bar',
                $attribute,
            )),
        );
    }
}
