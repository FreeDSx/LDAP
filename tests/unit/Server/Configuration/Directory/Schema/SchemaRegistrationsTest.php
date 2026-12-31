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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Schema;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\DeleteRequest;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaRegistrations;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class SchemaRegistrationsTest extends TestCase
{
    private SchemaRegistrations $subject;

    protected function setUp(): void
    {
        $this->subject = new SchemaRegistrations();
    }

    #[DataProvider('requestProvider')]
    public function test_only_a_write_of_a_set_that_leaves_its_name_is_permitted(
        RequestInterface $request,
        bool $isPermitted,
    ): void {
        self::assertSame(
            $isPermitted,
            $this->subject->permits($request),
        );
    }

    /**
     * @return iterable<string, array{RequestInterface, bool}>
     */
    public static function requestProvider(): iterable
    {
        $dn = SchemaSetFixture::dn('acme');
        $description = Change::replace(
            'description',
            'Colors',
        );

        yield 'an add' => [
            new AddRequest(SchemaSetFixture::entry('acme')),
            true,
        ];
        yield 'a modify of the description' => [
            new ModifyRequest(
                $dn,
                $description,
            ),
            true,
        ];
        yield 'a delete' => [
            new DeleteRequest($dn),
            true,
        ];
        yield 'a rename' => [
            new ModifyDnRequest(
                $dn,
                'cn=other',
                true,
            ),
            false,
        ];
        yield 'an add beneath a set' => [
            new AddRequest(Entry::create("cn=extra,$dn")),
            false,
        ];
        yield 'a modify of the container' => [
            new ModifyRequest(
                ConfigDn::Schemas->value,
                $description,
            ),
            false,
        ];
        yield 'a delete of the container' => [
            new DeleteRequest(ConfigDn::Schemas->value),
            false,
        ];
    }

    public function test_a_change_beside_the_description_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->permits(new ModifyRequest(
            SchemaSetFixture::dn('acme'),
            Change::replace(
                'description',
                'Colors',
            ),
            Change::add(
                'attributeTypes',
                SchemaSetFixture::BADGE,
            ),
        ));
    }
}
