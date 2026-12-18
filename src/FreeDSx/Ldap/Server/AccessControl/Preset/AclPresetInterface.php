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

namespace FreeDSx\Ldap\Server\AccessControl\Preset;

use FreeDSx\Ldap\Server\AccessControl\AclRules;

/**
 * A bundle of grants applied to a rule set, as AclRules::with() applies the ones RulePresets builds.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface AclPresetInterface
{
    public function applyTo(AclRules $rules): AclRules;
}
