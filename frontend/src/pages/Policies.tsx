import PageHeader from '../components/layout/PageHeader'
import SectionPlaceholder from '../components/ui/SectionPlaceholder'

export default function PoliciesPage() {
  return (
    <>
      <PageHeader
        title="Policies & Approvals"
        description="Inspect active policies and manage pending approvals."
      />
      <SectionPlaceholder
        icon="shield"
        message="Policy and approval integration will be implemented later."
        detail="This page is a structural placeholder. No policies or approval records are rendered yet."
      />
    </>
  )
}
