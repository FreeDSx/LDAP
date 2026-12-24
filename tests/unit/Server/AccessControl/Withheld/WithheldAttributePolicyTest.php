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

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl\Withheld;

use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldAttributePolicy;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class WithheldAttributePolicyTest extends TestCase
{
    private WithheldAttributePolicy $subject;

    protected function setUp(): void
    {
        $this->subject = new WithheldAttributePolicy(
            new RuleBasedAccessControl(AclRules::fromEmpty(
                confidential: [ConfidentialAccessRule::allowAny(Subject::authenticated())],
            )),
            SchemaResource::Core->load()->merge(SchemaResource::PasswordPolicy->load()),
        );
    }

    #[DataProvider('credentialProvider')]
    public function test_a_grant_does_not_open_a_credential_to_a_read_only_node(string $attribute): void
    {
        $token = NodeFixture::token(NodeFixture::entry());

        self::assertSame(
            [true, true],
            [
                $this->subject->isWithheldFromResult(
                    $attribute,
                    $token,
                ),
                $this->subject->filterReadsWithheldType(
                    $attribute,
                    $token,
                ),
            ],
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function credentialProvider(): array
    {
        return [
            'userPassword' => ['userPassword'],
            'userPassword with an option' => ['userPassword;binary'],
            'pwdHistory' => ['pwdHistory'],
        ];
    }

    public function test_a_grant_opens_a_credential_to_a_read_write_node(): void
    {
        self::assertFalse($this->subject->isWithheldFromResult(
            'userPassword',
            NodeFixture::token(NodeFixture::entry(role: NodeRole::ReadWrite)),
        ));
    }

    public function test_a_grant_opens_other_confidential_state_to_a_read_only_node(): void
    {
        self::assertFalse($this->subject->isWithheldFromResult(
            'pwdFailureTime',
            NodeFixture::token(NodeFixture::entry()),
        ));
    }
}
