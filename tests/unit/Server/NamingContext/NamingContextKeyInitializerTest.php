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

namespace Tests\Unit\FreeDSx\Ldap\Server\NamingContext;

use FreeDSx\Ldap\Server\Backend\Storage\Capability\NamingContextKeyStoreInterface;
use FreeDSx\Ldap\Server\NamingContext\NamingContextKeyInitializer;
use PHPUnit\Framework\TestCase;

final class NamingContextKeyInitializerTest extends TestCase
{
    public function test_it_keys_the_declared_contexts_before_checking_what_is_stored(): void
    {
        $steps = [];
        $keys = $this->createStub(NamingContextKeyStoreInterface::class);
        $keys
            ->method('mint')
            ->willReturnCallback(static function () use (&$steps): void {
                $steps[] = 'mint';
            });
        $keys
            ->method('assertOnlyDeclaredInUse')
            ->willReturnCallback(static function () use (&$steps): void {
                $steps[] = 'check';
            });

        (new NamingContextKeyInitializer($keys))->initialize();

        self::assertSame(
            [
                'mint',
                'check',
            ],
            $steps,
        );
    }

    public function test_it_never_drops_keys(): void
    {
        $keys = $this->createMock(NamingContextKeyStoreInterface::class);
        $keys
            ->expects(self::never())
            ->method('dropUnused');

        (new NamingContextKeyInitializer($keys))->initialize();
    }
}
