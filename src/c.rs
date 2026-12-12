use crate::{
    BorlandSymbol, CvQualifiers, DecoratedSymbol, FunctionSignature, ScopeComponent, SymbolEntity,
    SymbolName,
};

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct CDeclarator {
    pub identifier: String,
    pub text: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lowerings: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct FunctionSummary {
    pub function_name: String,
    pub qualified_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_discriminator: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub local_scope_discriminators: Vec<String>,
    pub scope: Vec<ClassifiedScopeComponent>,
    pub explicit_parameter_count: usize,
    pub is_variadic: bool,
    pub implicit_this: ImplicitThis,
    pub return_type: ReturnTypeSummary,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ClassifiedScopeComponent {
    pub name: String,
    pub classification: ScopeClassification,
    pub evidence: ScopeEvidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeClassification {
    Unknown,
    Class,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeEvidence {
    MangledName,
    ConstructorEncoding,
    DestructorEncoding,
    MemberCvQualifiers,
    LocalTypeEncoding,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImplicitThis {
    Unknown,
    Present,
    Absent,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReturnTypeSummary {
    NotEncoded,
}

pub(crate) fn function_summary(symbol: &BorlandSymbol) -> Option<FunctionSummary> {
    let BorlandSymbol::Decorated(decorated) = symbol else {
        return None;
    };
    let signature = match &decorated.entity {
        SymbolEntity::Function(signature) => signature,
        SymbolEntity::EmptyPrefixWrapper { wrapped }
        | SymbolEntity::TemplateStaticDataHelper { wrapped, .. } => match wrapped.as_ref() {
            SymbolEntity::Function(signature) => signature,
            _ => return None,
        },
        _ => return None,
    };
    let (function_name, qualified_name, rendered_scope) =
        crate::render::render_function_identity(decorated);
    let (class_evidence, implicit_this) = membership_evidence(decorated, signature);
    let last_scope = rendered_scope.len().checked_sub(1);
    let scope = rendered_scope
        .into_iter()
        .enumerate()
        .map(|(index, name)| {
            if matches!(decorated.scope[index], ScopeComponent::LocalScope { .. }) {
                ClassifiedScopeComponent {
                    name,
                    classification: ScopeClassification::Class,
                    evidence: ScopeEvidence::LocalTypeEncoding,
                }
            } else if Some(index) == last_scope
                && let Some(evidence) = class_evidence
            {
                ClassifiedScopeComponent {
                    name,
                    classification: ScopeClassification::Class,
                    evidence,
                }
            } else {
                ClassifiedScopeComponent {
                    name,
                    classification: ScopeClassification::Unknown,
                    evidence: ScopeEvidence::MangledName,
                }
            }
        })
        .collect();
    Some(FunctionSummary {
        function_name,
        qualified_name,
        name_discriminator: decorated.name_discriminator.clone(),
        local_scope_discriminators: decorated
            .scope
            .iter()
            .filter_map(|component| match component {
                ScopeComponent::LocalScope { discriminator, .. } => Some(discriminator.clone()),
                _ => None,
            })
            .collect(),
        scope,
        explicit_parameter_count: signature.parameters.len(),
        is_variadic: signature.variadic,
        implicit_this,
        return_type: ReturnTypeSummary::NotEncoded,
    })
}

fn membership_evidence(
    symbol: &DecoratedSymbol,
    signature: &FunctionSignature,
) -> (Option<ScopeEvidence>, ImplicitThis) {
    if symbol.scope.is_empty() {
        return (None, ImplicitThis::Absent);
    }
    match symbol.name {
        SymbolName::Constructor => (
            Some(ScopeEvidence::ConstructorEncoding),
            ImplicitThis::Present,
        ),
        SymbolName::Destructor => (
            Some(ScopeEvidence::DestructorEncoding),
            ImplicitThis::Present,
        ),
        _ if signature.qualifiers != CvQualifiers::default() => (
            Some(ScopeEvidence::MemberCvQualifiers),
            ImplicitThis::Present,
        ),
        _ => (None, ImplicitThis::Unknown),
    }
}
