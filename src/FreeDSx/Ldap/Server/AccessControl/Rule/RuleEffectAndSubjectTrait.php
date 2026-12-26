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
 * Reads the $effect, $subject and $name properties every rule's constructor promotes.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait RuleEffectAndSubjectTrait
{
    public function getEffect(): Effect
    {
        return $this->effect;
    }

    public function getSubject(): SubjectMatcherInterface
    {
        return $this->subject;
    }

    public function getName(): ?string
    {
        return $this->name;
    }
}
