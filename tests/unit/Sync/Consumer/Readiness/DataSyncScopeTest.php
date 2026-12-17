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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer\Readiness;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Operation\Request\SyncRequest;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncScope;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class DataSyncScopeTest extends TestCase
{
    public function test_the_base_is_spelled_by_primary_names(): void
    {
        $scope = $this->scopeOf(new ConsumerConfig((new ClientOptions())->setBaseDn('commonName=x,dc=foo,dc=bar')));

        self::assertSame(
            'cn=x,dc=foo,dc=bar',
            $scope->base->toString(),
        );
    }

    public function test_no_base_is_the_root(): void
    {
        $scope = $this->scopeOf(new ConsumerConfig(new ClientOptions()));

        self::assertSame(
            '',
            $scope->base->toString(),
        );
    }

    public function test_no_filter_is_the_filter_a_sync_sends_without_one(): void
    {
        $scope = $this->scopeOf(new ConsumerConfig(new ClientOptions()));

        self::assertSame(
            (new SyncRequest())->getFilter()->toString(),
            $scope->filter,
        );
    }

    public function test_a_filter_is_kept_as_its_string(): void
    {
        $scope = $this->scopeOf(new ConsumerConfig(
            new ClientOptions(),
            filter: Filters::equal(
                'ou',
                'people',
            ),
        ));

        self::assertSame(
            '(ou=people)',
            $scope->filter,
        );
    }

    public function test_scopes_differing_only_in_the_spelling_of_the_base_are_equal(): void
    {
        $scope = new DataSyncScope(
            new Dn('dc=foo,dc=bar'),
            '(objectClass=*)',
        );
        $respelled = new DataSyncScope(
            new Dn('DC=Foo,DC=Bar'),
            '(objectClass=*)',
        );

        self::assertTrue($scope->equals($respelled));
    }

    private function scopeOf(ConsumerConfig $config): DataSyncScope
    {
        return DataSyncScope::of(
            $config,
            new AttributeTypeSpelling(TestServerOptions::defaults()->getSchema()),
        );
    }
}
