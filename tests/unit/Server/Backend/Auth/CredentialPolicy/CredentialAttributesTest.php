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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class CredentialAttributesTest extends TestCase
{
    #[DataProvider('credentialProvider')]
    public function test_a_credential_is_named_with_any_options_or_case(string $description): void
    {
        self::assertTrue(CredentialAttributes::isCredential(
            $description,
            null,
        ));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function credentialProvider(): array
    {
        return [
            'userPassword' => ['userPassword'],
            'an option' => ['userPassword;binary'],
            'another case' => ['USERPASSWORD'],
            'pwdHistory' => ['pwdHistory'],
            'pwdHistory with an option' => ['pwdHistory;x-site'],
        ];
    }

    public function test_a_type_descending_from_a_credential_is_a_credential(): void
    {
        self::assertTrue(CredentialAttributes::isCredential(
            'sitePassword;x-edge',
            $this->schemaWithSubtype(),
        ));
    }

    public function test_another_attribute_is_not_a_credential(): void
    {
        self::assertFalse(CredentialAttributes::isCredential(
            'pwdFailureTime',
            SchemaResource::Core->load(),
        ));
    }

    public function test_credentials_are_restricted_for_a_read_only_node(): void
    {
        self::assertTrue(CredentialAttributes::areRestrictedFor(NodeFixture::token(NodeFixture::entry())));
    }

    public function test_credentials_are_not_restricted_for_a_read_write_node(): void
    {
        self::assertFalse(CredentialAttributes::areRestrictedFor(NodeFixture::token(NodeFixture::entry(
            role: NodeRole::ReadWrite,
        ))));
    }

    public function test_credentials_are_not_restricted_for_an_identity_that_is_not_a_node(): void
    {
        self::assertFalse(CredentialAttributes::areRestrictedFor(BindToken::fromDn('cn=user,dc=example,dc=com')));
    }

    private function schemaWithSubtype(): Schema
    {
        return (clone TestServerOptions::defaults()->getSchema())->addAttributeType(new AttributeType(
            '1.500.2',
            ['sitePassword'],
            superTypeOid: 'userPassword',
        ));
    }
}
