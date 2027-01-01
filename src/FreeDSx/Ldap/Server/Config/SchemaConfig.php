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

namespace FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\Exception\SchemaParseException;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Schema\SchemaValidationMode;

/**
 * The schemas the server ships and how strictly it enforces the schema it serves.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SchemaConfig
{
    private const SHIPPED = [
        SchemaResource::Core,
        SchemaResource::Nis,
        SchemaResource::PasswordPolicy,
        SchemaResource::Config,
    ];

    // Static to keep it out of serialized options.
    private static ?Schema $shipped = null;

    private SchemaValidationMode $validationMode = SchemaValidationMode::Strict;

    /**
     * How strictly entries are validated against the schema on add and modify.
     */
    public function getValidationMode(): SchemaValidationMode
    {
        return $this->validationMode;
    }

    public function setValidationMode(SchemaValidationMode $mode): self
    {
        $this->validationMode = $mode;

        return $this;
    }

    /**
     * The shipped schemas as one, read once.
     *
     * @throws SchemaParseException
     */
    public function resolve(): Schema
    {
        return self::$shipped ??= self::mergeShipped();
    }

    /**
     * @throws SchemaParseException
     */
    private static function mergeShipped(): Schema
    {
        $schema = new Schema();

        foreach (self::SHIPPED as $source) {
            $schema = $schema->merge($source->load());
        }

        return $schema;
    }
}
