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

namespace Tests\Integration\FreeDSx\Ldap\Sync\Concern;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapClient;

use function sprintf;

/**
 * Creates password policy subentries on the provider for the replica to receive.
 */
trait ProviderPasswordPolicyTrait
{
    /**
     * @param callable(LdapClient): void $write
     */
    abstract private function writeToProvider(callable $write): void;

    /**
     * A password policy subentry governing everything below ou=$ou under the people container.
     *
     * @param array<string, string> $policy
     */
    private function createPolicyOnProvider(
        string $ou,
        array $policy,
    ): void {
        $this->writeToProvider(static function (LdapClient $provider) use ($ou, $policy): void {
            $provider->create(Entry::fromArray(
                sprintf(
                    'ou=%s,ou=people,dc=foo,dc=bar',
                    $ou,
                ),
                [
                    'objectClass' => 'organizationalUnit',
                    'ou' => $ou,
                    'administrativeRole' => '2.5.23.4',
                ],
            ));
            $provider->create(Entry::fromArray(
                sprintf(
                    'cn=%s-policy,ou=%s,ou=people,dc=foo,dc=bar',
                    $ou,
                    $ou,
                ),
                [
                    'objectClass' => [
                        'top',
                        'subentry',
                        'pwdPolicy',
                    ],
                    'cn' => $ou . '-policy',
                    'subtreeSpecification' => '{}',
                    'pwdAttribute' => 'userPassword',
                ] + $policy,
            ));
        });
    }
}
