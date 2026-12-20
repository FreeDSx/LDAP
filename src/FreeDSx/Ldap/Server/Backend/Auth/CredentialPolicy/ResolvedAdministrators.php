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

namespace FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;

/**
 * The administrators an account is checked against.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ResolvedAdministrators
{
    /**
     * @param list<SubjectMatcherInterface|ResolvedAdministratorGroup> $subjects Each administrator.
     * @param bool $isUndecided Whether the administrators could not be listed or read.
     */
    public function __construct(
        public array $subjects = [],
        public bool $isUndecided = false,
    ) {}

    public static function undecided(): self
    {
        return new self(
            [],
            true,
        );
    }
}
