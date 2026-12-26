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

namespace FreeDSx\Ldap\Server\AccessControl\Rule;

use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;

/**
 * An ordered access control rule, whose effect applies once its subject matches.
 *
 * Implemented by the library's rule classes only, as the rule sets accept no other kind of rule.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface AclRuleInterface
{
    public function getEffect(): Effect;

    public function getSubject(): SubjectMatcherInterface;

    /**
     * The name a denial reports the rule by, or null when it has none.
     */
    public function getName(): ?string;

    /**
     * The same rule under the given name.
     *
     * @internal
     */
    public function named(?string $name): static;
}
